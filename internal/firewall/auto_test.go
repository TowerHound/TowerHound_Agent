package firewall

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func autoList(now time.Time, sources ...string) []AutoEntry {
	var out []AutoEntry
	for _, s := range sources {
		out = append(out, AutoEntry{Source: netip.MustParsePrefix(s), Until: now.Add(time.Hour)})
	}
	return out
}

func TestCompileAuto(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	list := autoList(now, "203.0.113.7/32", "2001:db8:1:2::/64")
	list = append(list, AutoEntry{netip.MustParsePrefix("203.0.113.8/32"), now.Add(90 * time.Second)},
		AutoEntry{netip.MustParsePrefix("203.0.113.9/32"), now.Add(-time.Second)})
	got, err := CompileAuto(list, AutoPorts, now)
	if err != nil {
		t.Fatal(err)
	}
	want := `table inet towerhound_auto
delete table inet towerhound_auto
table inet towerhound_auto {
	set block4 {
		type ipv4_addr
		flags timeout
		elements = {
			203.0.113.7 timeout 900s,
			203.0.113.8 timeout 90s
		}
	}
	set block6 {
		type ipv6_addr
		flags timeout
		elements = {
			2001:db8:1:2:: timeout 900s
		}
	}
	chain input {
		type filter hook input priority -6; policy accept;
		iifname "lo" accept
		tcp dport { 80, 443 } ip saddr @block4 drop
		udp dport 443 ip saddr @block4 drop
		tcp dport { 80, 443 } ip6 saddr & ffff:ffff:ffff:ffff:: @block6 drop
		udp dport 443 ip6 saddr & ffff:ffff:ffff:ffff:: @block6 drop
	}
}
`
	if got != want {
		t.Fatalf("got:\n%s", got)
	}
	for _, ports := range [][]AutoPort{{{"tcp", 22}}, {{"tcp", 80}, {"tcp", 8443}}, {{"udp", 80}}, {{"tcp", 2083}}} {
		if _, err := CompileAuto(list, ports, now); err == nil {
			t.Errorf("ports %v accepted", ports)
		}
	}
	for _, src := range []string{"0.0.0.0/0", "203.0.113.0/24", "2001:db8::/32", "2001:db8::1/128"} {
		if _, err := CompileAuto(autoList(now, src), AutoPorts, now); err == nil {
			t.Errorf("%s accepted", src)
		}
	}
	if one, _ := CompileAuto(list, []AutoPort{{"tcp", 80}}, now); strings.Contains(one, "443") {
		t.Errorf("port 443 closed:\n%s", one)
	}
}

func TestAutoListIsSeparateFromTheRules(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.apply(t, 1, "auto")
	rules := e.nft.table
	if err := e.m.LoadAuto(ctx, autoList(e.now, "198.51.100.1/32"), AutoPorts); err != nil {
		t.Fatal(err)
	}
	if e.nft.auto == "" || e.nft.table != rules {
		t.Fatalf("auto %q, rules changed: %v", e.nft.auto, e.nft.table != rules)
	}
	before := e.state(t)
	e.m.HeartbeatOK(e.now.Add(time.Second))
	e.apply(t, 2, "auto")
	if e.nft.auto == "" || before.Active().Revision != 1 {
		t.Fatal("a new revision removed the automatic list")
	}
	if err := e.m.LoadAuto(ctx, nil, nil); err != nil || e.nft.auto != "" || e.nft.table == "" {
		t.Fatalf("emptying the list: %v, auto %q", err, e.nft.auto)
	}
}

func TestFirewallOffAndRestartEmptyTheAutoList(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	list := autoList(e.now, "198.51.100.1/32")
	load := func() {
		t.Helper()
		if err := e.m.LoadAuto(ctx, list, AutoPorts); err != nil || e.nft.auto == "" {
			t.Fatalf("not loaded: %v", err)
		}
	}
	other := func() *Manager { // another process on the same server
		return &Manager{Dir: e.m.Dir, NFT: e.nft, Timer: e.timer, Now: e.m.Now, BootID: e.m.BootID}
	}
	load()
	if err := other().Off(ctx); err != nil || e.nft.auto != "" {
		t.Fatalf("firewall off: %v, auto %q", err, e.nft.auto)
	}
	if err := e.m.LoadAuto(ctx, list, AutoPorts); err == nil || err.Code != CodeDisabled || e.nft.auto != "" {
		t.Fatalf("loaded while off: %v", err)
	}
	if by := e.m.AutoOff(ctx); by != ReasonLocal {
		t.Fatalf("off by %q", by)
	}
	if err := e.m.On(); err != nil {
		t.Fatal(err)
	}
	load()
	other().Startup(ctx)
	if e.nft.auto != "" {
		t.Fatal("the list outlived a restart")
	}

	load()
	e.nft.fail = errors.New("nft: busy")
	if err := other().Off(ctx); err == nil {
		t.Fatal("firewall off reported success with addresses still blocked")
	}
	if err := e.m.LoadAuto(ctx, nil, nil); err == nil {
		t.Fatal("a failed removal went unnoticed")
	}
	e.nft.fail = nil
	if err := e.m.LoadAuto(ctx, nil, nil); err != nil || e.nft.auto != "" {
		t.Fatalf("not tried again: %v", err)
	}
}

// TestFirewallOffWithADamagedState: the emergency switch has to let everybody in even then.
func TestFirewallOffWithADamagedState(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.apply(t, 1, "auto")
	if err := e.m.LoadAuto(ctx, autoList(e.now, "198.51.100.1/32"), AutoPorts); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.m.stateFile(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Off(ctx); err == nil || !strings.Contains(err.Error(), "were removed") {
		t.Fatalf("%v", err)
	}
	if e.nft.auto != "" || e.nft.table != "" {
		t.Fatalf("auto %q, rules %q", e.nft.auto, e.nft.table)
	}
	if err := e.m.LoadAuto(ctx, autoList(e.now, "198.51.100.1/32"), AutoPorts); err == nil || e.nft.auto != "" {
		t.Fatalf("loaded without a state: %v", err)
	}
}
