package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/ips"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
)

const siteLogPath = "/var/www/vhosts/system/site.example/logs/proxy_access_ssl_log"

// pleskSite is the part of an nginx configuration that writes the log of the test site.
func pleskSite(extra string) string {
	return "http { server { server_name site.example; " + extra + " access_log " + siteLogPath + "; } }"
}

// autoNFT keeps the script of the automatically blocked addresses.
type autoNFT struct {
	auto string
	list string // the known bad addresses
	fail error
}

func (f *autoNFT) Load(_ context.Context, s string) error {
	if f.fail != nil {
		return f.fail
	}
	if strings.Contains(s, firewall.ListTableName) {
		if f.list = s; !strings.Contains(s, "{") {
			f.list = ""
		}
		return nil
	}
	if f.auto = s; !strings.Contains(s, "{") {
		f.auto = ""
	}
	return nil
}
func (*autoNFT) Fingerprint(context.Context) (string, error) { return "", firewall.ErrNoTable }
func (*autoNFT) Delete(context.Context) error                { return nil }
func (*autoNFT) Version(context.Context) (string, error)     { return "1.0.9", nil }
func (f *autoNFT) ListApplies(context.Context) (bool, error) { return f.list != "", nil }
func (*autoNFT) Usable(context.Context) error                { return nil }

type blockBench struct {
	t   *testing.T
	a   *Agent
	nft *autoNFT
	log string
}

func newBlockBench(t *testing.T, nginx string) *blockBench {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	b := &blockBench{t: t, nft: &autoNFT{}, log: root + siteLogPath}
	os.MkdirAll(filepath.Dir(b.log), 0o755)
	appendLog(t, b.log, "")
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	os.MkdirAll(paths.StateDir, 0o700)
	b.a = &Agent{Paths: paths, Config: &config.Agent{AgentID: "A1"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		MetricsHost:   metrics.Host{Root: root},
		wakeHeartbeat: make(chan struct{}, 1),
		Firewall:      &firewall.Manager{Dir: filepath.Join(dir, "fw"), NFT: b.nft},
		AccessLogs: &accesslog.Discoverer{Root: root, NginxDump: func(context.Context) ([]byte, error) { return []byte(nginx), nil },
			SystemOwned: func(string) bool { return true }}}
	b.a.ipsAllowed.Store(true)
	b.a.ipsMayBlock.Store(true)
	b.a.metricsPlan.Store(trafficPlan(t, true))
	b.contact(0)
	raw, _ := json.Marshal(storedIPSPolicy{AgentID: "A1", Args: json.RawMessage(ipsArgs(ips.ModeBlock))})
	os.WriteFile(paths.IPSPolicyFile(), raw, 0o600)
	b.a.loadIPSPolicy()
	b.a.trafficTick(context.Background()) // starts at the end of the log
	for range 25 {                        // enough to tell the format
		appendLog(t, b.log, `198.51.100.1 - - [15/Dec/2026:09:00:00 +0000] "GET /old HTTP/1.1" 200 1 "-" "-"`)
	}
	b.a.trafficTick(context.Background())
	return b
}

// contact sets how long ago the API answered.
func (b *blockBench) contact(ago time.Duration) {
	at := time.Now().Add(-ago)
	b.a.contact.Store(&at)
}

// send logs an attack: with the path no browser sends that is proof, else a page elsewhere may have caused it.
func (b *blockBench) send(ip, dir, ua string) {
	b.t.Helper()
	stamp := time.Now().UTC().Format("02/Jan/2006:15:04:05 +0000")
	for _, shell := range []string{"wso", "alfa", "c99", "r57"} {
		appendLog(b.t, b.log, fmt.Sprintf(`%s - - [%s] "GET %s%s.php HTTP/1.1" 404 10 "-" "%s"`, ip, stamp, dir, shell, ua))
	}
	b.a.trafficTick(context.Background())
}

func (b *blockBench) blocked(ip string, want bool, what string) {
	b.t.Helper()
	if got := strings.Contains(b.nft.auto, ip+" timeout"); got != want {
		b.t.Fatalf("%s: %s blocked %v, want %v\n%s", what, ip, got, want, b.nft.auto)
	}
}

func (b *blockBench) heldBy(ip string) string {
	b.t.Helper()
	info, _ := b.a.ipsInfo(context.Background())
	for _, d := range info.Decisions {
		if d.Address == ip {
			return d.HeldBy
		}
	}
	b.t.Fatalf("%s is not listed: %+v", ip, info.Decisions)
	return ""
}

const (
	byHand     = "/../"
	attackTool = "sqlmap/1.8"
	aBrowser   = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
)

func TestAttackerIsBlocked(t *testing.T) {
	b := newBlockBench(t, pleskSite(""))
	b.send("203.0.113.5", byHand, attackTool)
	b.blocked("203.0.113.5", true, "an attack tool")
	info, _ := b.a.ipsInfo(context.Background())
	if info.Mode != ips.ModeBlock || info.Blocking.OffBy != "" || info.Blocking.Listed != 1 || !info.Decisions[0].Blocked {
		t.Fatalf("%+v", info)
	}
	select {
	case <-b.a.wakeHeartbeat:
	default:
		t.Fatal("the panel is not told at once")
	}
	b.send("203.0.113.9", byHand, attackTool)
	b.blocked("203.0.113.9", false, "a panel user")
	b.a.unblockAll()
	b.blocked("203.0.113.5", false, "the agent stops")
}

// TestForgedAddressIsNotBlocked: whoever connects from a network the web server trusts writes the visitor's address
// themselves. Cloudflare's networks are open to everybody.
func TestForgedAddressIsNotBlocked(t *testing.T) {
	b := newBlockBench(t, pleskSite("set_real_ip_from 104.16.0.0/13; real_ip_header CF-Connecting-IP;"))
	b.send("203.0.113.5", byHand, attackTool)
	b.blocked("203.0.113.5", false, "the address in a header")
	if by := b.heldBy("203.0.113.5"); by != ips.HeldProxy {
		t.Fatalf("held by %q", by)
	}
}

// TestVisitorOfAnotherSiteIsNotBlocked: images on a page elsewhere make its visitor's browser request web shells.
func TestVisitorOfAnotherSiteIsNotBlocked(t *testing.T) {
	b := newBlockBench(t, pleskSite(""))
	for ip, ua := range map[string]string{"203.0.113.5": aBrowser, "203.0.113.6": attackTool, "203.0.113.7": "-"} {
		b.send(ip, "/", ua) // a script on the page chooses the User-Agent
		b.blocked(ip, false, ua)
		if by := b.heldBy(ip); by != ips.HeldPage {
			t.Fatalf("%s held by %q", ua, by)
		}
	}
}

// TestASiteCannotStopTheProtection: a page of a site makes its visitors log in there and puts an attack into the request.
// The Referer proves the login, but not that the visitor wanted the attack.
func TestASiteCannotStopTheProtection(t *testing.T) {
	for name, c := range map[string]struct {
		query, ua string
		logins    int
		blocked   int
	}{
		"plain":                    {"", aBrowser, 20, 10},
		"jndi":                     {"?q=$%7Bjndi:ldap://x%7D", aBrowser, 4, 0},
		"a command":                {"?q=;id", aBrowser, 4, 0},
		"an attack tool":           {"", attackTool, 4, 0},
		"many logins with attacks": {"?q=$%7Bjndi:ldap://x%7D", attackTool, 20, 10},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBlockBench(t, pleskSite(""))
			stamp := time.Now().UTC().Format("02/Jan/2006:15:04:05 +0000")
			var lines []string
			for v := range 50 {
				for i := range c.logins {
					lines = append(lines, fmt.Sprintf(`198.18.0.%d - - [%s] "POST /a%d/login%s HTTP/1.1" 200 10 "https://site.example/" "%s"`, v+1, stamp, i, c.query, c.ua))
				}
			}
			appendLog(t, b.log, lines...)
			b.a.trafficTick(context.Background())
			if n := strings.Count(b.nft.auto, "198.18.0."); n != c.blocked {
				t.Fatalf("%d visitors blocked, want %d", n, c.blocked)
			}
			b.send("203.0.113.5", byHand, aBrowser)
			b.blocked("203.0.113.5", true, "an attacker after that")
			if info, _ := b.a.ipsInfo(context.Background()); info.Blocking.BreakerAt != 0 {
				t.Fatal("the circuit breaker opened")
			}
		})
	}
}

func TestEverybodyIsLetInWithoutTheAPI(t *testing.T) {
	ctx := context.Background()
	b := newBlockBench(t, pleskSite(""))
	b.send("203.0.113.5", byHand, attackTool)
	b.contact(4 * time.Minute)
	b.a.trafficTick(ctx)
	b.blocked("203.0.113.5", true, "four minutes")
	b.contact(6 * time.Minute)
	b.a.trafficTick(ctx)
	b.blocked("203.0.113.5", false, "six minutes")
	b.send("203.0.113.6", byHand, attackTool)
	b.blocked("203.0.113.6", false, "an attack without the API")
	if info, _ := b.a.ipsInfo(ctx); info.Blocking.OffBy != blockOffAPI || info.Decisions[0].EndedBy != blockOffAPI {
		t.Fatalf("%+v", info)
	}
	b.contact(0)
	b.a.trafficTick(ctx)
	b.send("203.0.113.6", byHand, attackTool)
	b.blocked("203.0.113.6", true, "the API is back")
}

func TestLocalSwitchesEndBlocking(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		off  func(b *blockBench)
		want string
	}{
		"firewall off":              {func(b *blockBench) { b.a.Firewall.Off(ctx) }, firewall.ReasonLocal},
		"no permission any more":    {func(b *blockBench) { b.a.ipsMayBlock.Store(false) }, blockOffPolicy},
		"scoring off":               {func(b *blockBench) { b.a.ipsAllowed.Store(false) }, ""},
		"nft fails":                 {func(b *blockBench) { b.nft.fail = errors.New("busy") }, ""},
		"SSH listens on both ports": {func(b *blockBench) { b.a.webPorts, b.a.webPortsAt = nil, time.Now() }, blockOffPorts},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBlockBench(t, pleskSite(""))
			b.send("203.0.113.5", byHand, attackTool)
			b.blocked("203.0.113.5", true, "before")
			c.off(b)
			b.send("203.0.113.6", byHand, attackTool)
			b.nft.fail = nil
			b.a.trafficTick(ctx)
			b.blocked("203.0.113.5", false, "after")
			b.blocked("203.0.113.6", false, "after")
			if info, _ := b.a.ipsInfo(ctx); info.Blocking.OffBy != c.want {
				t.Fatalf("off by %q, want %q", info.Blocking.OffBy, c.want)
			}
		})
	}
}

// TestPortsOfRemoteAccessStayOpen: SSH or a VPN on port 443 is a common way around strict networks.
func TestPortsOfRemoteAccessStayOpen(t *testing.T) {
	const stream = "stream { server { listen 443; ssl_preread on; proxy_pass $upstream; } }"
	const t443, u443 = "tcp dport 443", "udp dport 443"
	for name, c := range map[string]struct {
		tcp, udp string // who has port 443
		nginx    string
		want     string // the rule for port 443
	}{
		"nginx":                {"nginx", "nginx", pleskSite(""), "both"},
		"sshd":                 {"sshd", "", pleskSite(""), ""},
		"sslh":                 {"sslh-select", "", pleskSite(""), ""},
		"HAProxy":              {"haproxy", "", pleskSite(""), ""},
		"nobody knows":         {"", "", pleskSite(""), ""},
		"nginx passes it on":   {"nginx", "nginx", pleskSite("") + stream, ""},
		"a VPN next to nginx":  {"nginx", "openvpn", pleskSite(""), "tcp"},
		"nginx, broken config": {"nginx", "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBlockBench(t, pleskSite(""))
			root := b.a.MetricsHost.Root
			table := map[string]string{}
			listener := func(proto, pid, name, port, state string) {
				inode := "50" + pid
				fd := filepath.Join(root, "proc", pid, "fd")
				os.MkdirAll(fd, 0o755)
				if name != "" {
					os.WriteFile(filepath.Join(root, "proc", pid, "comm"), []byte(name+"\n"), 0o644)
				}
				os.Symlink("socket:["+inode+"]", filepath.Join(fd, "3"))
				table[proto] += "   0: 00000000:" + port + " 00000000:0000 " + state + " 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0 100 0 0 10 0\n"
			}
			listener("tcp", "101", "apache2", "0050", "0A")
			listener("tcp", "102", c.tcp, "01BB", "0A")
			if c.udp != "" {
				listener("udp", "103", c.udp, "01BB", "07")
			}
			os.MkdirAll(filepath.Join(root, "proc/net"), 0o755)
			for proto, lines := range table {
				os.WriteFile(filepath.Join(root, "proc/net", proto), []byte("  sl  local_address\n"+lines), 0o644)
			}
			b.a.AccessLogs.NginxDump = func(context.Context) ([]byte, error) { return []byte(c.nginx), nil }
			b.a.webPortsAt = time.Time{}
			b.send("203.0.113.5", byHand, attackTool)
			b.blocked("203.0.113.5", true, "on port 80")
			tcp, udp := strings.Contains(b.nft.auto, "tcp dport { 80, 443 }"), strings.Contains(b.nft.auto, u443)
			if tcp != (c.want == "both" || c.want == "tcp") || udp != (c.want == "both") || strings.Contains(b.nft.auto, t443) {
				t.Fatalf("want %q:\n%s", c.want, b.nft.auto)
			}
		})
	}
}
