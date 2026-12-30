package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rangesString(rs []Range) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.String()
	}
	return strings.Join(parts, " ")
}

func item(t *testing.T, typ, src string, allow bool) Item {
	t.Helper()
	switch typ {
	case SourceIP:
		a := netip.MustParseAddr(src)
		return Item{Range{a, a}, Priority(SourceIP, a.BitLen(), allow), allow}
	default:
		p := netip.MustParsePrefix(src)
		return Item{PrefixRange(p), Priority(typ, p.Bits(), allow), allow}
	}
}

func TestFlattenPrecedence(t *testing.T) {
	// deny 10.0.0.0/8, allow 10.1.0.0/16 inside it, deny 10.1.2.3 inside that; a country allow under all of it.
	items := []Item{
		item(t, SourceCIDR, "10.0.0.0/8", false),
		item(t, SourceCIDR, "10.1.0.0/16", true),
		item(t, SourceIP, "10.1.2.3", false),
		{PrefixRange(netip.MustParsePrefix("10.0.0.0/7")), Priority(SourceCountry, 0, true), true},
	}
	allow, deny := Flatten(items)
	if got, want := rangesString(allow), "10.1.0.0-10.1.2.2 10.1.2.4-10.1.255.255 11.0.0.0/8"; got != want {
		t.Errorf("allow = %s, want %s", got, want)
	}
	if got, want := rangesString(deny), "10.0.0.0/16 10.1.2.3 10.2.0.0-10.255.255.255"; got != want {
		t.Errorf("deny = %s, want %s", got, want)
	}
}

func TestFlattenEqualSpecificityAllowWins(t *testing.T) {
	allow, deny := Flatten([]Item{item(t, SourceCIDR, "192.0.2.0/24", false), item(t, SourceCIDR, "192.0.2.0/24", true)})
	if rangesString(allow) != "192.0.2.0/24" || len(deny) != 0 {
		t.Errorf("allow=%v deny=%v", allow, deny)
	}
}

func TestFlattenCIDRBeatsCountry(t *testing.T) {
	// A /8 CIDR block beats a country range that is more specific (/24): the class decides first.
	country := Item{PrefixRange(netip.MustParsePrefix("1.2.3.0/24")), Priority(SourceCountry, 0, false), false}
	allow, deny := Flatten([]Item{country, item(t, SourceCIDR, "1.0.0.0/8", true)})
	if rangesString(allow) != "1.0.0.0/8" || len(deny) != 0 {
		t.Errorf("allow=%v deny=%v", allow, deny)
	}
}

func TestFlattenTopOfSpace(t *testing.T) {
	allow, _ := Flatten([]Item{item(t, SourceCIDR, "255.255.255.0/24", true)})
	if rangesString(allow) != "255.255.255.0/24" {
		t.Errorf("allow=%v", allow)
	}
	allow, _ = Flatten([]Item{item(t, SourceCIDR, "ffff::/16", true), item(t, SourceIP, "ffff::1", true)})
	if rangesString(allow) != "ffff::/16" {
		t.Errorf("allow6=%v", allow)
	}
}

func TestRangeString(t *testing.T) {
	for in, want := range map[string]string{"10.0.0.0/8": "10.0.0.0/8", "10.0.0.1-10.0.0.1": "10.0.0.1", "10.0.0.1-10.0.0.6": "10.0.0.1-10.0.0.6",
		"2001:db8::/32": "2001:db8::/32", "::ffff:1.2.3.0/120": "1.2.3.0/24"} {
		r, err := parseRange(in)
		if err != nil || r.String() != want {
			t.Errorf("%s → %v %v, want %s", in, r, err, want)
		}
	}
}

func spec(t *testing.T, js string) *Spec {
	t.Helper()
	s, err := ParseSpec([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseSpecRejects(t *testing.T) {
	base := `"revision":1,"confirm":"auto","auto_timeout":60,"confirm_timeout":0`
	for name, js := range map[string]string{
		"unknown field":   `{` + base + `,"scopes":[],"x":1}`,
		"bad mode":        `{` + base + `,"scopes":[{"id":"a","ports":"22","protocol":"tcp","mode":"open","rules":[]}]}`,
		"overlap":         `{` + base + `,"scopes":[{"id":"a","ports":"20-30","protocol":"tcp","mode":"denylist","rules":[]},{"id":"b","ports":"22","protocol":"both","mode":"denylist","rules":[]}]}`,
		"two all scopes":  `{` + base + `,"scopes":[{"id":"a","ports":"*","protocol":"tcp","mode":"denylist","rules":[]},{"id":"b","ports":"*","protocol":"both","mode":"denylist","rules":[]}]}`,
		"conflict":        `{` + base + `,"scopes":[{"id":"a","ports":"22","protocol":"tcp","mode":"denylist","rules":[{"action":"allow","type":"cidr","source":"10.0.0.0/8","expires_at":null},{"action":"deny","type":"cidr","source":"10.1.0.0/8","expires_at":null}]}]}`,
		"country no geo":  `{` + base + `,"scopes":[{"id":"a","ports":"22","protocol":"tcp","mode":"denylist","rules":[{"action":"deny","type":"country","source":"CN","expires_at":null}]}]}`,
		"bad ip":          `{` + base + `,"scopes":[{"id":"a","ports":"22","protocol":"tcp","mode":"denylist","rules":[{"action":"deny","type":"ip","source":"10.0.0.0/8","expires_at":null}]}]}`,
		"bad port":        `{` + base + `,"scopes":[{"id":"a","ports":"0","protocol":"tcp","mode":"denylist","rules":[]}]}`,
		"short window":    `{"revision":1,"confirm":"user","auto_timeout":60,"confirm_timeout":30,"scopes":[]}`,
		"revision 0":      `{"revision":0,"confirm":"auto","auto_timeout":60,"confirm_timeout":0,"scopes":[]}`,
		"leading zero":    `{` + base + `,"scopes":[{"id":"a","ports":"022","protocol":"tcp","mode":"denylist","rules":[]}]}`,
		"duplicate ports": `{` + base + `,"scopes":[{"id":"a","ports":"22,20-25","protocol":"tcp","mode":"denylist","rules":[]}]}`,
	} {
		if _, err := ParseSpec([]byte(js)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCompile(t *testing.T) {
	s := spec(t, `{"revision":3,"confirm":"user","auto_timeout":60,"confirm_timeout":300,
		"geo":{"version":"2026-12","countries":{"CN":{"sha256":"`+strings.Repeat("a", 64)+`","ranges":2}}},
		"scopes":[
		 {"id":"ssh","ports":"22","protocol":"tcp","mode":"allowlist","rules":[{"action":"allow","type":"ip","source":"203.0.113.7","expires_at":null},{"action":"allow","type":"cidr","source":"2001:db8::/32","expires_at":null}]},
		 {"id":"web","ports":"80,443","protocol":"both","mode":"denylist","rules":[{"action":"deny","type":"ip","source":"198.51.100.9","expires_at":100}]},
		 {"id":"all","ports":"*","protocol":"tcp","mode":"denylist","rules":[{"action":"deny","type":"country","source":"CN","expires_at":null},{"action":"allow","type":"ip","source":"1.2.3.4","expires_at":null}]}]}`)
	geo := GeoLists{"CN": {V4: []Range{PrefixRange(netip.MustParsePrefix("1.2.3.0/24"))}, V6: []Range{PrefixRange(netip.MustParsePrefix("2400:da00::/32"))}}}
	c, err := Compile(s, geo, 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet towerhound\ndelete table inet towerhound\ntable inet towerhound {",
		"type filter hook input priority -5; policy accept;",
		"ct state established,related accept",
		"tcp dport 22 jump scope_0",
		"tcp dport { 80, 443 } jump scope_1\n\t\tudp dport { 80, 443 } jump scope_1",
		"meta l4proto tcp jump scope_2",
		"ip saddr @s0_allow4 accept",
		"ip6 saddr @s0_allow6 accept",
		"1.2.3.0/30, 1.2.3.5-1.2.3.255",
		"\t\tdrop\n\t}\n\t# scope web",
	} {
		if !strings.Contains(c.Script, want) {
			t.Errorf("script lacks %q:\n%s", want, c.Script)
		}
	}
	// The expired rule in scope web is left out; the scope keeps its jump and returns without a decision.
	if strings.Contains(c.Script, "198.51.100.9") || strings.Contains(c.Script, "s1_deny4") {
		t.Errorf("expired rule rendered:\n%s", c.Script)
	}
	// Specific scopes are evaluated before the all-ports scope.
	if strings.Index(c.Script, "jump scope_2") < strings.Index(c.Script, "jump scope_1") {
		t.Errorf("all-ports scope before specific scope:\n%s", c.Script)
	}
	if c.Elements4 != 4 || c.Elements6 != 2 {
		t.Errorf("elements = %d/%d", c.Elements4, c.Elements6)
	}
	empty, _ := Compile(spec(t, `{"revision":4,"confirm":"auto","auto_timeout":60,"confirm_timeout":0,"scopes":[]}`), nil, 0)
	if !empty.Empty || strings.Contains(empty.Script, "{") {
		t.Errorf("empty script:\n%s", empty.Script)
	}
}

// ---- manager ----

type fakeNFT struct {
	table  string // current script, "" if absent
	auto   string // the same for the table of the automatically blocked addresses
	list   string // and the one of the known bad addresses
	renews int    // of its lease
	loads  int
	fail   error
	broken bool // Fingerprint reports a changed table
}

func (f *fakeNFT) Load(_ context.Context, s string) error {
	if f.fail != nil {
		return f.fail
	}
	if strings.Contains(s, AutoTableName) {
		if f.auto = s; !strings.Contains(s, "{") {
			f.auto = ""
		}
		return nil
	}
	if strings.Contains(s, ListTableName) {
		switch {
		case strings.HasPrefix(s, "flush set"):
			if f.list == "" {
				return errors.New("nft: No such file or directory")
			}
			f.renews++
		case strings.Contains(s, "{"):
			f.list = s
		default:
			f.list = ""
		}
		return nil
	}
	f.loads++
	if strings.Contains(s, "{") {
		f.table = s
	} else {
		f.table = ""
	}
	f.broken = false
	return nil
}
func (f *fakeNFT) Fingerprint(context.Context) (string, error) {
	if f.table == "" {
		return "", ErrNoTable
	}
	if f.broken {
		return "changed", nil
	}
	return digest([]byte(f.table)), nil
}
func (f *fakeNFT) Delete(context.Context) error            { f.table = ""; return nil }
func (f *fakeNFT) Version(context.Context) (string, error) { return "1.0.9", nil }
func (f *fakeNFT) ListApplies(context.Context) (bool, error) {
	return f.list != "", nil
}
func (f *fakeNFT) Usable(context.Context) error { return nil }

type fakeTimer struct {
	units []string
	argv  [][]string
	fail  error
}

func (f *fakeTimer) ScheduleGuard(_ context.Context, unit string, _ time.Duration, argv []string) error {
	if f.fail != nil {
		return f.fail
	}
	f.units = append(f.units, unit)
	f.argv = append(f.argv, argv)
	return nil
}

type env struct {
	m     *Manager
	nft   *fakeNFT
	timer *fakeTimer
	now   time.Time
	boot  string
	geo   map[string][]byte
}

func newEnv(t *testing.T) *env {
	e := &env{nft: &fakeNFT{}, timer: &fakeTimer{}, now: time.Unix(1_800_000_000, 0), boot: "boot-1", geo: map[string][]byte{}}
	e.m = &Manager{
		Dir: t.TempDir(), NFT: e.nft, Timer: e.timer,
		GuardArgv: func(rev int64, stage string) []string {
			return []string{"agent", "firewall", "guard", fmt.Sprint(rev), stage}
		},
		FetchGeo: func(_ context.Context, _, cc string) ([]byte, error) {
			if b, ok := e.geo[cc]; ok {
				return b, nil
			}
			return nil, errors.New("404")
		},
		Now:    func() time.Time { return e.now },
		BootID: func() string { return e.boot },
	}
	return e
}

const sshSpec = `{"revision":%d,"confirm":"%s","auto_timeout":60,"confirm_timeout":300,"scopes":[
	{"id":"ssh","ports":"22","protocol":"tcp","mode":"denylist","rules":[{"action":"deny","type":"ip","source":"203.0.113.%d","expires_at":null}]}]}`

func (e *env) apply(t *testing.T, rev int, confirm string) *Result {
	t.Helper()
	r, err := e.m.Apply(context.Background(), spec(t, fmt.Sprintf(sshSpec, rev, confirm, rev)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *env) state(t *testing.T) *State {
	t.Helper()
	s, err := e.m.Status()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func lastEvent(s *State) string {
	if len(s.Events) == 0 {
		return ""
	}
	ev := s.Events[len(s.Events)-1]
	return fmt.Sprintf("%d %s %s", ev.Revision, ev.Event, ev.Reason)
}

func TestApplyAutoConfirmsAfterHeartbeat(t *testing.T) {
	e := newEnv(t)
	r := e.apply(t, 1, ConfirmAuto)
	if r.State != "pending" || r.AutoDeadline != e.now.Unix()+60 || len(e.timer.units) != 1 {
		t.Fatalf("result %+v, timers %v", r, e.timer.units)
	}
	if !strings.Contains(e.nft.table, "203.0.113.1") {
		t.Fatal("rules not loaded")
	}
	// A heartbeat that started before the load does not count.
	if e.m.HeartbeatOK(e.now.Add(-time.Second)) {
		t.Fatal("old heartbeat accepted")
	}
	if !e.m.HeartbeatOK(e.now.Add(time.Second)) {
		t.Fatal("heartbeat not accepted")
	}
	s := e.state(t)
	if s.Pending != nil || s.Confirmed == nil || s.Confirmed.Revision != 1 || lastEvent(s) != "1 confirmed auto" {
		t.Fatalf("state %+v, %s", s, lastEvent(s))
	}
	// The guard has nothing to do any more.
	if msg, err := e.m.Guard(context.Background(), 1, StageAuto); err != nil || !strings.HasPrefix(msg, "nothing to do") {
		t.Fatal(msg, err)
	}
}

func TestUserConfirmationAndTimeout(t *testing.T) {
	e := newEnv(t)
	e.apply(t, 1, ConfirmAuto)
	e.m.HeartbeatOK(e.now.Add(time.Second))
	confirmed := e.nft.table

	e.now = e.now.Add(time.Minute)
	r := e.apply(t, 2, ConfirmUser)
	if r.UserDeadline != e.now.Unix()+300 || len(e.timer.units) != 3 {
		t.Fatalf("result %+v timers %v", r, e.timer.units)
	}
	e.m.HeartbeatOK(e.now.Add(time.Second))
	if s := e.state(t); s.Pending == nil || !s.Pending.AutoOK {
		t.Fatal("automatic stage not recorded")
	}
	// The automatic-stage guard does nothing once a heartbeat went through.
	if msg, _ := e.m.Guard(context.Background(), 2, StageAuto); !strings.HasPrefix(msg, "nothing to do") {
		t.Fatal(msg)
	}
	// Not confirmed in time: the user-stage deadline rolls back to revision 1.
	e.now = e.now.Add(301 * time.Second)
	e.m.Tick(context.Background())
	s := e.state(t)
	if s.Pending != nil || s.Confirmed.Revision != 1 || e.nft.table != confirmed || lastEvent(s) != "2 rolled_back not_confirmed" {
		t.Fatalf("state %+v %s", s, lastEvent(s))
	}
	if _, err := os.Stat(filepath.Join(e.m.Dir, "rev-2.nft")); !os.IsNotExist(err) {
		t.Error("rolled back script kept")
	}

	e.apply(t, 3, ConfirmUser)
	if _, err := e.m.Confirm(context.Background(), 2); err == nil || err.Code != CodeNotPending {
		t.Fatalf("confirming another revision: %v", err)
	}
	if r, err := e.m.Confirm(context.Background(), 3); err != nil || r.State != "confirmed" {
		t.Fatal(r, err)
	}
	if r, err := e.m.Confirm(context.Background(), 3); err != nil || r.State != "confirmed" {
		t.Fatal("repeated confirmation", r, err)
	}
	if _, err := os.Stat(filepath.Join(e.m.Dir, "rev-1.nft")); !os.IsNotExist(err) {
		t.Error("replaced confirmed script kept")
	}
}

func TestGuardRollsBackWithoutHeartbeat(t *testing.T) {
	e := newEnv(t)
	e.apply(t, 1, ConfirmUser)
	if len(e.timer.argv) != 2 || strings.Join(e.timer.argv[0], " ") != "agent firewall guard 1 auto" {
		t.Fatalf("guard argv %v", e.timer.argv)
	}
	// The agent was killed: the timer process runs the guard.
	if msg, err := e.m.Guard(context.Background(), 1, StageAuto); err != nil || !strings.HasPrefix(msg, "rolled back") {
		t.Fatal(msg, err)
	}
	s := e.state(t)
	if e.nft.table != "" || s.Pending != nil || s.Confirmed != nil || lastEvent(s) != "1 rolled_back api_unreachable" {
		t.Fatalf("table %q state %+v %s", e.nft.table, s, lastEvent(s))
	}
}

func TestApplyRefusedWithoutTimer(t *testing.T) {
	e := newEnv(t)
	e.timer.fail = errors.New("systemd-run not found")
	if _, err := e.m.Apply(context.Background(), spec(t, fmt.Sprintf(sshSpec, 1, ConfirmAuto, 1))); err == nil || err.Code != CodeGuard {
		t.Fatal(err)
	}
	if e.nft.loads != 0 {
		t.Fatal("rules loaded without a rollback timer")
	}
}

func TestApplyNftErrorKeepsPrevious(t *testing.T) {
	e := newEnv(t)
	e.apply(t, 1, ConfirmAuto)
	e.m.HeartbeatOK(e.now.Add(time.Second))
	e.nft.fail = errors.New("syntax error")
	if _, err := e.m.Apply(context.Background(), spec(t, fmt.Sprintf(sshSpec, 2, ConfirmAuto, 2))); err == nil || err.Code != CodeNft {
		t.Fatal(err)
	}
	s := e.state(t)
	if s.Pending != nil || s.Confirmed.Revision != 1 || lastEvent(s) != "2 failed nft_error" {
		t.Fatalf("%+v %s", s, lastEvent(s))
	}
}

func TestStaleRevision(t *testing.T) {
	e := newEnv(t)
	e.apply(t, 5, ConfirmAuto)
	e.m.HeartbeatOK(e.now.Add(time.Second))
	if _, err := e.m.Apply(context.Background(), spec(t, fmt.Sprintf(sshSpec, 4, ConfirmAuto, 4))); err == nil || err.Code != CodeStaleRevision {
		t.Fatal(err)
	}
}

func TestStartupAfterRebootLoadsConfirmed(t *testing.T) {
	e := newEnv(t)
	e.apply(t, 1, ConfirmAuto)
	e.m.HeartbeatOK(e.now.Add(time.Second))
	confirmed := e.nft.table
	e.apply(t, 2, ConfirmUser)
	e.nft.table = "" // reboot: the kernel forgot every rule
	e.boot = "boot-2"
	e.m.Startup(context.Background())
	s := e.state(t)
	if e.nft.table != confirmed || s.Pending != nil || lastEvent(s) != "2 rolled_back reboot" {
		t.Fatalf("%+v %s", s, lastEvent(s))
	}
}

func TestStartupAfterAgentRestartKeepsPending(t *testing.T) {
	e := newEnv(t)
	e.apply(t, 1, ConfirmUser)
	pending := e.nft.table
	e.nft.table = ""
	e.now = e.now.Add(20 * time.Second)
	e.m.Startup(context.Background())
	if e.nft.table != pending || e.state(t).Pending == nil {
		t.Fatal("pending rule set not loaded again")
	}
	e.now = e.now.Add(time.Minute) // past the automatic deadline without a heartbeat
	e.m.Startup(context.Background())
	if s := e.state(t); s.Pending != nil || lastEvent(s) != "1 rolled_back api_unreachable" {
		t.Fatalf("%+v %s", s, lastEvent(s))
	}
}

func TestDriftRepair(t *testing.T) {
	e := newEnv(t)
	e.apply(t, 1, ConfirmAuto)
	e.m.HeartbeatOK(e.now.Add(time.Second))
	loaded := e.nft.table

	e.nft.table = "" // nft flush ruleset
	e.now = e.now.Add(2 * DriftInterval)
	e.m.Tick(context.Background())
	s := e.state(t)
	if e.nft.table != loaded || s.Drift.Count != 1 || s.Drift.LastReason != ReasonMissing || lastEvent(s) != "1 drift_repaired missing" {
		t.Fatalf("%+v %s", s, lastEvent(s))
	}
	e.nft.broken = true
	e.now = e.now.Add(2 * DriftInterval)
	e.m.Tick(context.Background())
	if s := e.state(t); s.Drift.Count != 2 || s.Drift.LastReason != ReasonModified {
		t.Fatalf("%+v", s.Drift)
	}
	// Within the interval nothing is checked.
	e.nft.table = ""
	e.m.Tick(context.Background())
	if e.nft.table != "" {
		t.Fatal("checked before the interval")
	}
}

func TestExpiredRulesAreDropped(t *testing.T) {
	e := newEnv(t)
	exp := e.now.Unix() + 3600
	js := fmt.Sprintf(`{"revision":1,"confirm":"auto","auto_timeout":60,"confirm_timeout":0,"scopes":[
		{"id":"all","ports":"*","protocol":"both","mode":"denylist","rules":[{"action":"deny","type":"ip","source":"198.51.100.1","expires_at":%d},{"action":"deny","type":"ip","source":"198.51.100.2","expires_at":null}]}]}`, exp)
	if _, err := e.m.Apply(context.Background(), spec(t, js)); err != nil {
		t.Fatal(err)
	}
	e.m.HeartbeatOK(e.now.Add(time.Second))
	e.now = time.Unix(exp, 0)
	e.m.Tick(context.Background())
	if strings.Contains(e.nft.table, "198.51.100.1") || !strings.Contains(e.nft.table, "198.51.100.2") {
		t.Fatalf("table:\n%s", e.nft.table)
	}
	if s := e.state(t); lastEvent(s) != "1 expired 1" {
		t.Fatal(lastEvent(s))
	}
}

func TestLocalOffAndPolicy(t *testing.T) {
	e := newEnv(t)
	disabled := ""
	e.m.Disabled = func() string { return disabled }
	e.apply(t, 1, ConfirmAuto)
	e.m.HeartbeatOK(e.now.Add(time.Second))
	loaded := e.nft.table

	if err := e.m.Off(context.Background()); err != nil || e.nft.table != "" {
		t.Fatal(err)
	}
	if _, err := e.m.Apply(context.Background(), spec(t, fmt.Sprintf(sshSpec, 2, ConfirmAuto, 2))); err == nil || err.Code != CodeDisabled {
		t.Fatal(err)
	}
	e.m.Tick(context.Background())
	if e.nft.table != "" {
		t.Fatal("table loaded while switched off")
	}
	if err := e.m.On(); err != nil {
		t.Fatal(err)
	}
	e.m.Tick(context.Background())
	if e.nft.table != loaded {
		t.Fatal("confirmed rule set not loaded after firewall on")
	}

	disabled = ReasonPolicy
	e.m.Tick(context.Background())
	info, _ := e.m.Info(context.Background())
	if e.nft.table != "" || info.DisabledBy != ReasonPolicy {
		t.Fatalf("policy switch: table %q, %+v", e.nft.table, info)
	}
	disabled = ""
	e.m.Tick(context.Background())
	if e.nft.table != loaded {
		t.Fatal("not loaded after the policy switch was removed")
	}
}

func TestGeoListsVerifiedAndCached(t *testing.T) {
	e := newEnv(t)
	list := []byte("# CN\n1.0.1.0/24\n1.0.2.0-1.0.3.255\n2400:da00::/32\n")
	sum := sha256.Sum256(list)
	js := `{"revision":1,"confirm":"auto","auto_timeout":60,"confirm_timeout":0,"geo":{"version":"2026-12","countries":{"CN":{"sha256":"` +
		hex.EncodeToString(sum[:]) + `","ranges":3}}},"scopes":[{"id":"all","ports":"*","protocol":"both","mode":"denylist","rules":[{"action":"deny","type":"country","source":"CN","expires_at":null}]}]}`

	e.geo["CN"] = []byte("1.0.1.0/24\n") // does not match the signed digest
	if _, err := e.m.Apply(context.Background(), spec(t, js)); err == nil || err.Code != CodeGeoUnavailable {
		t.Fatal(err)
	}
	e.geo["CN"] = list
	r, err := e.m.Apply(context.Background(), spec(t, js))
	if err != nil {
		t.Fatal(err)
	}
	if r.Elements4 != 1 || r.Elements6 != 1 || !strings.Contains(e.nft.table, "1.0.1.0-1.0.3.255") {
		t.Fatalf("%+v\n%s", r, e.nft.table)
	}
	delete(e.geo, "CN") // cached now
	if _, err := e.m.Apply(context.Background(), spec(t, strings.Replace(js, `"revision":1`, `"revision":2`, 1))); err != nil {
		t.Fatal(err)
	}
}

func TestInfoAndAck(t *testing.T) {
	e := newEnv(t)
	e.m.HostFirewalls = func(context.Context) []HostFirewall { return []HostFirewall{{HostPlesk, true}} }
	e.apply(t, 1, ConfirmUser)
	info, seq := e.m.Info(context.Background())
	b, _ := json.Marshal(info)
	if info.Pending == nil || info.Pending.Revision != 1 || !info.TablePresent || seq != 1 || len(info.Events) != 1 ||
		!strings.Contains(string(b), `"host_firewalls":[{"name":"plesk_firewall","active":true}]`) {
		t.Fatalf("%s seq %d", b, seq)
	}
	e.m.AckEvents(seq)
	if info, _ := e.m.Info(context.Background()); len(info.Events) != 0 {
		t.Fatal("events not acknowledged")
	}
	e.m.Unsupported = func(context.Context) string { return ReasonUserMode }
	if info, _ := e.m.Info(context.Background()); info.Supported || info.Reason != ReasonUserMode {
		t.Fatalf("%+v", info)
	}
}

func TestKernelSupported(t *testing.T) {
	for rel, want := range map[string]bool{"3.10.0-1160.el7.x86_64": false, "4.9.0": false, "4.18.0-553.el8": true, "6.8.0-49-generic": true, "x": false} {
		if KernelSupported(rel) != want {
			t.Errorf("%s: want %v", rel, want)
		}
	}
}

func TestDetectHostFirewalls(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"/usr/local/psa/var/modules/firewall", "/etc/ufw", "/etc/csf", "/etc/fail2ban"} {
		_ = os.MkdirAll(root+d, 0o755)
	}
	_ = os.WriteFile(root+"/etc/ufw/ufw.conf", []byte("ENABLED=no\n"), 0o644)
	_ = os.WriteFile(root+"/etc/csf/csf.conf", nil, 0o644)
	got := DetectHostFirewalls(context.Background(), root, func(_ context.Context, u string) bool { return u == "fail2ban.service" })
	want := []HostFirewall{{HostPlesk, false}, {HostUFW, false}, {HostCSF, true}, {HostFail2ban, true}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestRangePrefix(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.0-10.255.255.255": "10.0.0.0/8", "0.0.0.0-255.255.255.255": "0.0.0.0/0", "10.0.0.0-10.0.0.0": "10.0.0.0",
		"10.0.0.1-10.0.0.2": "10.0.0.1-10.0.0.2", "10.0.0.0-10.0.1.254": "10.0.0.0-10.0.1.254", "2001:db8::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff": "2001:db8::/32",
		"::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": "::/0", "10.0.0.128-10.0.0.255": "10.0.0.128/25",
	} {
		r, err := parseRange(in)
		if err != nil || r.String() != want {
			t.Errorf("%s → %q %v, want %s", in, r.String(), err, want)
		}
	}
}
