package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func ranges(t *testing.T, list ...string) []Range {
	t.Helper()
	var out []Range
	for _, s := range list {
		r, err := parseRange(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (e *env) sync(t *testing.T, l *List) *ListLoaded {
	t.Helper()
	n, err := e.m.SyncList(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCompileList(t *testing.T) {
	s := spec(t, `{"revision":1,"confirm":"auto","auto_timeout":60,"confirm_timeout":0,
		"geo":{"version":"2026-12","countries":{"CN":{"sha256":"`+strings.Repeat("a", 64)+`","ranges":2}}},
		"scopes":[
		 {"id":"ssh","ports":"22","protocol":"tcp","mode":"allowlist","rules":[{"action":"allow","type":"ip","source":"198.51.100.7","expires_at":null},{"action":"allow","type":"cidr","source":"2001:db8::/32","expires_at":500},{"action":"deny","type":"ip","source":"198.51.100.8","expires_at":null}]},
		 {"id":"all","ports":"*","protocol":"both","mode":"denylist","rules":[{"action":"allow","type":"country","source":"CN","expires_at":null},{"action":"allow","type":"ip","source":"198.51.100.9","expires_at":100}]},
		 {"id":"web","ports":"80,443","protocol":"both","mode":"denylist","rules":[{"action":"allow","type":"ip","source":"198.51.100.10","expires_at":null}]}]}`)
	allows, until := listAllows(s, 200)
	if until != 500 {
		t.Errorf("until = %d", until)
	}
	got, n := compileList(ranges(t, "198.51.100.0/24", "203.0.113.5", "2001:db8:5::-2001:db8:7::"), ranges(t, "198.51.100.200", "2001:db8:5::/64"), allows)
	want := `table inet towerhound_list
delete table inet towerhound_list
table inet towerhound_list {
	set lease {
		type inet_proto
		flags timeout
		elements = { tcp timeout 900s, udp timeout 900s }
	}
	set allow0_4 {
		type ipv4_addr
		flags interval
		elements = {
			198.51.100.7
		}
	}
	set allow0_6 {
		type ipv6_addr
		flags interval
		elements = {
			2001:db8::/32
		}
	}
	set allow1_4 {
		type ipv4_addr
		flags interval
		elements = {
			198.51.100.10
		}
	}
	set block4 {
		type ipv4_addr
		flags interval
		elements = {
			198.51.100.0-198.51.100.199, 198.51.100.201-198.51.100.255, 203.0.113.5
		}
	}
	set block6 {
		type ipv6_addr
		flags interval
		elements = {
			2001:db8:5:1::-2001:db8:7::
		}
	}
	chain input {
		type filter hook input priority -7; policy accept;
		ct state established,related accept
		iifname "lo" accept
		tcp flags & (syn | ack) != syn accept
		tcp dport 22 ip saddr @allow0_4 accept
		tcp dport 22 ip6 saddr @allow0_6 accept
		tcp dport { 80, 443 } ip saddr @allow1_4 accept
		udp dport { 80, 443 } ip saddr @allow1_4 accept
		meta l4proto @lease ip saddr @block4 drop
		meta l4proto @lease ip6 saddr @block6 drop
	}
}
`
	if got != want {
		t.Errorf("got:\n%s", got)
	}
	if n.V4 != 3 || n.V6 != 1 {
		t.Errorf("loaded %+v", n)
	}
	// Everything exempt: nothing is left to load.
	if got, n := compileList(ranges(t, "203.0.113.5"), ranges(t, "203.0.113.0/24"), nil); strings.Contains(got, "{") || n.V4 != 0 {
		t.Errorf("got:\n%s", got)
	}
}

func TestSyncListLoadsOnceAndRenews(t *testing.T) {
	e := newEnv(t)
	l := &List{ID: "a", Block: ranges(t, "203.0.113.5")}
	first := e.sync(t, l)
	script := e.nft.list
	if first.V4 != 1 || script == "" {
		t.Fatalf("not loaded: %+v", first)
	}
	e.nft.list = "same"
	e.now = e.now.Add(ListLease/3 - time.Second)
	if e.sync(t, l); e.nft.list != "same" || e.nft.renews != 0 {
		t.Fatal("touched too early")
	}
	e.now = e.now.Add(time.Second)
	if e.sync(t, l); e.nft.list != "same" || e.nft.renews != 1 {
		t.Fatalf("lease not renewed: %d", e.nft.renews)
	}
	// Somebody removed the table ("nft flush ruleset"): the renewal fails and all of it is loaded again.
	e.nft.list = ""
	e.now = e.now.Add(ListLease / 3)
	if e.sync(t, l); e.nft.list != script {
		t.Fatal("not loaded again")
	}
	if e.sync(t, &List{ID: "b", Block: ranges(t, "203.0.113.6")}); !strings.Contains(e.nft.list, "203.0.113.6") {
		t.Fatal("new list not loaded")
	}
	if e.sync(t, nil); e.nft.list != "" {
		t.Fatal("not removed")
	}
}

func TestSyncListFollowsTheAllowRules(t *testing.T) {
	e := newEnv(t)
	l := &List{ID: "a", Block: ranges(t, "203.0.113.0/24")}
	e.sync(t, l)
	if strings.Contains(e.nft.list, "allow") {
		t.Fatalf("got:\n%s", e.nft.list)
	}
	rules := fmt.Sprintf(`{"revision":1,"confirm":"auto","auto_timeout":60,"confirm_timeout":0,"scopes":[
		{"id":"ssh","ports":"22","protocol":"tcp","mode":"denylist","rules":[{"action":"allow","type":"ip","source":"203.0.113.9","expires_at":%d}]}]}`, e.now.Unix()+60)
	if _, err := e.m.Apply(context.Background(), spec(t, rules)); err != nil {
		t.Fatal(err)
	}
	table := e.nft.table
	if e.sync(t, l); !strings.Contains(e.nft.list, "tcp dport 22 ip saddr @allow0_4 accept") {
		t.Fatalf("the allow rule is not in front of the list:\n%s", e.nft.list)
	}
	if e.nft.table != table {
		t.Fatal("the port access rules changed")
	}
	e.now = e.now.Add(time.Minute)
	if e.sync(t, l); strings.Contains(e.nft.list, "allow") {
		t.Fatal("the allow rule outlived its end")
	}
}

func TestLeaseRuns(t *testing.T) {
	set := "table inet towerhound_list {\n\tset lease {\n\t\ttype inet_proto\n\t\tflags timeout\n%s\t}\n}\n"
	if !leaseRuns(fmt.Sprintf(set, "\t\telements = { tcp timeout 15m expires 14m58s,\n\t\t\t     udp timeout 15m expires 14m58s }\n")) {
		t.Error("the lease runs")
	}
	if leaseRuns(fmt.Sprintf(set, "")) {
		t.Error("the lease is over")
	}
}

func TestFirewallOffRemovesTheList(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := &List{ID: "a", Block: ranges(t, "203.0.113.5")}
	other := func() *Manager { // another process on the same server
		return &Manager{Dir: e.m.Dir, NFT: e.nft, Timer: e.timer, Now: e.m.Now, BootID: e.m.BootID}
	}
	e.sync(t, l)
	if err := other().Off(ctx); err != nil || e.nft.list != "" {
		t.Fatalf("firewall off: %v, list %q", err, e.nft.list)
	}
	if _, err := e.m.SyncList(ctx, l); err == nil || err.Code != CodeDisabled || err.Message != ReasonLocal || e.nft.list != "" {
		t.Fatalf("loaded while off: %v", err)
	}
	if err := e.m.On(); err != nil {
		t.Fatal(err)
	}
	if e.sync(t, l); e.nft.list == "" {
		t.Fatal("not loaded after firewall on")
	}
	other().Startup(ctx)
	if e.nft.list != "" {
		t.Fatal("the list outlived a restart")
	}
}

func TestFirewallOffRemovesTheListWithADamagedState(t *testing.T) {
	e := newEnv(t)
	l := &List{ID: "a", Block: ranges(t, "203.0.113.5")}
	e.sync(t, l)
	if err := os.WriteFile(e.m.stateFile(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Off(context.Background()); err == nil || e.nft.list != "" {
		t.Fatalf("%v, list %q", err, e.nft.list)
	}
	if _, err := e.m.SyncList(context.Background(), l); err == nil || e.nft.list != "" {
		t.Fatal("loaded without a state")
	}
}

func TestSyncListFailureIsTriedAgain(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := &List{ID: "a", Block: ranges(t, "203.0.113.5")}
	e.nft.fail = errors.New("nft: busy")
	if _, err := e.m.SyncList(ctx, l); err == nil || err.Code != CodeNft {
		t.Fatalf("%v", err)
	}
	e.nft.fail = nil
	e.sync(t, l)
	e.nft.fail = errors.New("nft: busy")
	if _, err := e.m.SyncList(ctx, nil); err == nil {
		t.Fatal("a failed removal went unnoticed")
	}
	if err := e.m.Off(ctx); err == nil {
		t.Fatal("firewall off reported success with the list still loaded")
	}
	e.nft.fail = nil
	if e.sync(t, nil); e.nft.list != "" {
		t.Fatal("not tried again")
	}
}

// BenchmarkCompileList measures the agent's own share of loading a full list.
func BenchmarkCompileList(b *testing.B) {
	block := make([]Range, MaxList)
	for i := range block {
		a := netip.AddrFrom4([4]byte{byte(1 + i>>16), byte(i >> 8), byte(i), 1})
		block[i] = Range{a, a}
	}
	b.ReportAllocs()
	for b.Loop() {
		compileList(block, nil, nil)
	}
}
