package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/iplist"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

// listBench is an agent with a firewall and an API that has a list.
type listBench struct {
	t      *testing.T
	a      *Agent
	nft    *autoNFT
	key    ed25519.PrivateKey
	answer map[string]any
	asked  []string
}

func newListBench(t *testing.T) *listBench {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	before := trust.ListKeys
	trust.ListKeys = trust.KeySet{"list-key": pub}
	t.Cleanup(func() { trust.ListKeys = before })

	b := &listBench{t: t, nft: &autoNFT{}, key: priv}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/firewall/ip-list") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		b.asked = append(b.asked, r.URL.RequestURI())
		if b.answer == nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(b.answer)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	dir := t.TempDir()
	paths := config.Paths{ConfigDir: filepath.Join(dir, "etc"), StateDir: filepath.Join(dir, "var")}
	if err := paths.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	id, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	client, err := api.New(api.Options{BaseURL: srv.URL + "/agent/v1", Signer: id, AgentID: "A1", RootCAs: roots, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	b.a = &Agent{Paths: paths, Config: &config.Agent{AgentID: "A1"}, Log: log, Client: client,
		wakeHeartbeat: make(chan struct{}, 1), wakeIPList: make(chan struct{}, 1), wakePoll: make(chan struct{}, 1)}
	b.a.intervals = api.DefaultIntervals
	if b.a.state, err = state.Open(paths.StateFile()); err != nil {
		t.Fatal(err)
	}
	b.restart()
	return b
}

// restart reads the files again, as a new process does.
func (b *listBench) restart() {
	b.a.Firewall = &firewall.Manager{Dir: filepath.Join(b.a.Paths.StateDir, "fw"), NFT: b.nft}
	b.a.Firewall.Startup(context.Background())
	b.a.ipsMayBlock.Store(true)
	b.contact(0)
	b.a.ipListOffer.Store(0)
	b.a.loadIPList()
}

func (b *listBench) contact(ago time.Duration) {
	at := time.Now().Add(-ago)
	b.a.contact.Store(&at)
}

func (b *listBench) publish(version int64, made time.Time, addrs ...string) {
	l := &iplist.List{Version: version, IssuedAt: made.Unix(), Sources: []iplist.Source{{Name: "Example", URL: "https://list.example", Notice: "CC BY 4.0"}}}
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		l.Ranges = append(l.Ranges, firewall.Range{Lo: a, Hi: a})
	}
	packed := iplist.Encode(l)
	b.answer = map[string]any{"state": "update", "version": version, "key_id": "list-key", "server_time": time.Now().Unix(),
		"list": base64.StdEncoding.EncodeToString(packed),
		"sig":  base64.StdEncoding.EncodeToString(ed25519.Sign(b.key, append([]byte(iplist.SignedPrefix), packed...)))}
	b.offer(version)
}

func (b *listBench) offer(version int64) {
	resp := &api.HeartbeatResponse{}
	if err := json.Unmarshal(fmt.Appendf(nil, `{"ip_list":{"version":%d}}`, version), resp); err != nil {
		b.t.Fatal(err)
	}
	b.a.offerIPList(resp)
}

func (b *listBench) command(on bool, allow ...string) api.CommandResult {
	b.t.Helper()
	version := strings.Repeat(hex.EncodeToString([]byte{byte(len(allow))}), 32)
	args, _ := json.Marshal(map[string]any{"version": version, "enabled": on,
		"exempt": map[string]any{"panel": []string{}, "server": []string{}, "allow": append([]string{}, allow...)}})
	v, rj := command.Checker{Policy: policy.Load("/nonexistent")}.Check(&command.Payload{Action: policy.IPList, Args: args})
	if rj != nil {
		b.t.Fatal(rj)
	}
	id := "01JF9A2C4E6G8J0K2M4P6R8T0A"
	b.a.handleIPList(context.Background(), id, v, time.Now().Unix())
	var res api.CommandResult
	b.a.state.View(func(s state.State) { _ = json.Unmarshal(s.Commands[id].Result, &res) })
	return res
}

func (b *listBench) round(wantOff string, blocked bool) *api.IPListInfo {
	b.t.Helper()
	b.a.syncIPList(context.Background())
	info := b.a.ipListInfo()
	if info.OffBy != wantOff || info.Loaded != blocked || (b.nft.list != "") != blocked {
		b.t.Fatalf("off_by %q loaded %v, want %q %v\n%s", info.OffBy, info.Loaded, wantOff, blocked, b.nft.list)
	}
	return info
}

func TestKnownBadAddressesFollowThePanel(t *testing.T) {
	b := newListBench(t)
	b.publish(5, time.Now(), "203.0.113.5", "203.0.113.6")
	if info := b.round("", false); info.Enabled || info.PolicyVersion != nil || len(b.asked) != 0 {
		t.Fatalf("something happened without the panel: %+v, %v", info, b.asked)
	}
	if res := b.command(true, "203.0.113.6"); res.Status != "succeeded" {
		t.Fatalf("%+v", res)
	}
	info := b.round("", true)
	if info.Version != 5 || info.IPv4 != 1 || info.PolicyVersion == nil || b.asked[0] != "/agent/v1/firewall/ip-list?version=0" {
		t.Fatalf("%+v %v", info, b.asked)
	}
	if !strings.Contains(b.nft.list, "203.0.113.5") || strings.Contains(b.nft.list, "203.0.113.6") {
		t.Fatalf("the allowed address is not left out:\n%s", b.nft.list)
	}
	// The next list replaces it; the same one is not asked for again.
	b.publish(6, time.Now(), "203.0.113.7")
	b.round("", true)
	b.round("", true)
	if !strings.Contains(b.nft.list, "203.0.113.7") || strings.Contains(b.nft.list, "203.0.113.5") || len(b.asked) != 2 {
		t.Fatalf("not updated, asked %v:\n%s", b.asked, b.nft.list)
	}
	local := ReadIPList(b.a.Paths)
	if local.Enabled {
		t.Fatal("enabled without agent.toml")
	}
	if err := (&config.Agent{AgentID: "A1"}).Save(b.a.Paths.AgentFile()); err != nil {
		t.Fatal(err)
	}
	if local = ReadIPList(b.a.Paths); !local.Enabled || local.Version != 6 || local.Ranges != 1 || local.Sources[0].Notice != "CC BY 4.0" {
		t.Fatalf("%+v", local)
	}
	// After a restart the stored list is used with the first heartbeat, without another download.
	b.answer, b.nft.list = nil, ""
	b.restart()
	b.round(ipListOffNone, false)
	b.offer(6)
	b.round("", true)

	b.command(false)
	b.round("", false)
	if f, _ := os.ReadFile(b.a.Paths.IPListFile()); string(f) != `{"highest":6,"signed":null}` {
		t.Fatalf("the list is still on disk: %s", f)
	}
	// Switched on again, an older list is refused although the server has none.
	b.command(true)
	b.publish(5, time.Now(), "203.0.113.5")
	if info := b.round(ipListOffNone, false); info.Error != iplist.ErrOlder {
		t.Fatalf("%+v", info)
	}
	b.a.removeIPList()
}

func TestKnownBadAddressesAreLiftedWhenNobodyCouldSwitchThemOff(t *testing.T) {
	b := newListBench(t)
	b.command(true)
	b.publish(5, time.Now(), "203.0.113.5")
	b.round("", true)

	b.contact(ipListAPITimeout + time.Second)
	b.round(blockOffAPI, false)
	b.contact(0)
	b.round("", true)

	b.a.offerIPList(&api.HeartbeatResponse{}) // the API has no list for this server any more
	b.round(ipListOffNone, false)
	b.offer(5)
	b.round("", true)

	b.a.ipsMayBlock.Store(false) // policy.toml
	b.round(blockOffPolicy, false)
	b.a.ipsMayBlock.Store(true)
	b.round("", true)

	if err := b.a.Firewall.Off(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.round(firewall.ReasonLocal, false)
	if err := b.a.Firewall.On(); err != nil {
		t.Fatal(err)
	}
	b.round("", true)

	b.nft.fail = errors.New("nft: busy")
	b.publish(6, time.Now(), "203.0.113.6")
	b.a.syncIPList(context.Background())
	if info := b.a.ipListInfo(); info.OffBy != firewall.ReasonNftError || info.Loaded {
		t.Fatalf("%+v", info)
	}
	b.nft.fail = nil
	b.round(firewall.ReasonNftError, false) // not at once again
	b.a.ipList.nextNft = time.Time{}
	b.round("", true)

	b.a.removeIPList() // the agent stops
	if b.nft.list != "" {
		t.Fatal("still blocked after the agent stopped")
	}
}

func TestATrustedProxyIsNeverBlocked(t *testing.T) {
	b := newListBench(t)
	b.command(true)
	b.publish(5, time.Now(), "192.0.2.1", "198.51.100.9", "203.0.113.5", "2001:db8:1::9")
	b.round("", true)
	if !strings.Contains(b.nft.list, "203.0.113.5") {
		t.Fatalf("not blocked:\n%s", b.nft.list)
	}
	// policy.toml changed: at once, without a new list.
	b.a.metricsPol.Store(&policy.Metrics{TrustedProxies: []string{"203.0.113.5", "::ffff:198.51.100.0/120", "198.51.100.0/24", "2001:db8:1::/48"}})
	b.round("", true)
	for _, a := range []string{"203.0.113.5", "198.51.100.9", "2001:db8:1::9"} {
		if strings.Contains(b.nft.list, a) {
			t.Errorf("%s is blocked:\n%s", a, b.nft.list)
		}
	}
	if !strings.Contains(b.nft.list, "192.0.2.1") {
		t.Errorf("the others are not blocked any more:\n%s", b.nft.list)
	}
}

func TestAnOldOrForgedListIsNotUsed(t *testing.T) {
	b := newListBench(t)
	b.command(true)
	b.round(ipListOffNone, false)
	b.publish(5, time.Now().Add(-iplist.MaxAge-time.Hour), "203.0.113.5")
	b.round(ipListOffExpired, false)

	b.publish(6, time.Now(), "203.0.113.6")
	b.round("", true)
	b.publish(7, time.Now(), "203.0.113.7")
	b.answer["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	if info := b.round("", true); info.Error != iplist.ErrSignature || info.Version != 6 {
		t.Fatalf("%+v", info)
	}
	asked := len(b.asked)
	if b.round("", true); len(b.asked) != asked {
		t.Fatal("a refused list is asked for again at once")
	}

	// A changed file is not used either.
	f, _ := os.ReadFile(b.a.Paths.IPListFile())
	var stored storedIPList
	_ = json.Unmarshal(f, &stored)
	stored.Signed.Sig = base64.StdEncoding.EncodeToString(make([]byte, 64))
	f, _ = json.Marshal(stored)
	_ = os.WriteFile(b.a.Paths.IPListFile(), f, 0o600)
	b.answer = nil
	b.restart()
	b.round(ipListOffNone, false)

	// The setting of another account does not apply.
	b.a.Config = &config.Agent{AgentID: "A2"}
	b.restart()
	if b.a.ipListPolicy.Load() != nil {
		t.Fatal("the setting of another agent id was used")
	}
}

func TestIPListCommandNeedsTheLocalPermission(t *testing.T) {
	for _, c := range []struct {
		toml    string
		enabled bool
		code    string
	}{
		{"", true, ""},
		{`mode = "monitor"`, true, command.CodePolicyDenied},
		{`allow = ["scan_all"]`, true, command.CodePolicyDenied},
		{"[firewall]\nenabled = false", true, command.CodePolicyDenied},
		{`mode = "monitor"`, false, ""}, // switching off always works
	} {
		pol, err := policy.Parse([]byte(c.toml))
		if err != nil {
			t.Fatal(err)
		}
		args := fmt.Appendf(nil, `{"version":"%s","enabled":%v,"exempt":{"panel":[],"server":[],"allow":[]}}`, strings.Repeat("a", 64), c.enabled)
		_, rj := command.Checker{Policy: pol}.Check(&command.Payload{Action: policy.IPList, Args: args})
		if (rj == nil) != (c.code == "") || rj != nil && rj.Code != c.code {
			t.Errorf("%q %v: %v, want %q", c.toml, c.enabled, rj, c.code)
		}
	}
	_, rj := command.Checker{Policy: policy.Load("/nonexistent")}.Check(&command.Payload{Action: policy.IPList, Args: json.RawMessage(`{"enabled":true}`)})
	if rj == nil || rj.Code != command.CodeInvalidArgs {
		t.Errorf("%v", rj)
	}
}

func TestIPListCommandInUserMode(t *testing.T) {
	b := newListBench(t)
	b.a.Firewall = nil
	if res := b.command(true); res.Status != "failed" || res.Error.Code != firewall.CodeUnsupported || b.a.ipListPolicy.Load() != nil {
		t.Fatalf("%+v", res)
	}
}
