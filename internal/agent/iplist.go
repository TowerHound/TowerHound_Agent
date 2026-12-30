package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/command"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/iplist"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

// ---- known bad addresses (protocol §21) ----
//
// The panel switches the list on per server with a signed ip_list command. This loop downloads the signed list, keeps it in
// a firewall table of its own and takes it out again: when it is switched off in the panel or on the server, when the API
// has none for this server (any more), when it cannot be reached, when the list is too old, and when the agent stops.

const (
	ipListTick      = 5 * time.Second
	ipListOwnEvery  = time.Minute
	ipListWakeEvery = 30 * time.Second
	// ipListAPITimeout is how long the list stays without an answer of the API: nobody could switch it off in the panel then.
	ipListAPITimeout = 15 * time.Minute

	ipListRetry      = 5 * time.Minute // after a download failed
	ipListRetryWrong = time.Hour       // after the API sent a list that cannot be used
	ipListRetryNft   = time.Minute
)

// Reasons the list is not in the firewall besides those of the firewall (api.IPListInfo.OffBy).
const (
	ipListOffNone    = "no_list"
	ipListOffExpired = "expired"
)

// storedIPListPolicy is the setting on disk. The agent id keeps it from surviving a move to another account.
type storedIPListPolicy struct {
	AgentID string          `json:"agent_id"`
	Args    json.RawMessage `json:"args"`
}

// storedIPList is the list on disk. Highest outlives the list itself: an older one is never accepted, also after the
// list was switched off for a while.
type storedIPList struct {
	Highest int64          `json:"highest"`
	Signed  *iplist.Signed `json:"signed"`
}

// ipListState belongs to the loop.
type ipListState struct {
	highest  int64
	list     *iplist.List
	stored   bool // a copy of the list is on disk
	refused  string
	nextLoad time.Time // no download before
	nextNft  time.Time // no load before, after nft failed
	own      []netip.Addr
	ownAt    time.Time
	wokeAt   time.Time
	dirty    bool // something the panel should see soon
}

func (a *Agent) loadIPList() {
	a.ipListPolicy.Store(nil)
	a.ipList = ipListState{}
	if b, err := os.ReadFile(a.Paths.IPListPolicyFile()); err == nil {
		p, err := parseStoredIPList(b, a.Config.AgentID)
		if err != nil {
			a.Log.Warn("cannot read the setting of the known bad addresses; they are not blocked until the panel sends it again", "err", err)
		}
		a.ipListPolicy.Store(p)
	} else if !errors.Is(err, os.ErrNotExist) {
		a.Log.Warn("cannot read the setting of the known bad addresses", "err", err)
	}
	b, err := os.ReadFile(a.Paths.IPListFile())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var f storedIPList
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		a.Log.Warn("cannot read the known bad addresses; the list is downloaded again", "err", err)
		return
	}
	a.ipList.highest, a.ipList.stored = f.Highest, f.Signed != nil
	if f.Signed == nil {
		return
	}
	// Checked again: the file could have been changed.
	l, lerr := iplist.Open(*f.Signed, trust.ListKeys, a.Client.Now())
	if lerr != nil {
		a.Log.Warn("the stored list of known bad addresses cannot be used; it is downloaded again", "err", lerr)
		return
	}
	a.ipList.list = l
	a.ipList.highest = max(a.ipList.highest, l.Version)
}

// parseStoredIPList returns nil for the setting of another agent id.
func parseStoredIPList(b []byte, agentID string) (*iplist.Policy, error) {
	var f storedIPListPolicy
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if f.AgentID != agentID {
		return nil, nil
	}
	return iplist.ParsePolicy(f.Args)
}

func (a *Agent) ipListLoop(ctx context.Context) {
	defer a.removeIPList()
	for {
		a.syncIPList(ctx)
		if !sleep(ctx, ipListTick, a.wakeIPList) {
			return
		}
	}
}

// removeIPList takes the list out of the firewall when the agent stops.
func (a *Agent) removeIPList() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := a.Firewall.SyncList(ctx, nil); err != nil {
		a.Log.Error("cannot remove the known bad addresses; the kernel does it within minutes", "err", err.Message)
	}
}

// syncIPList is one round of the loop.
func (a *Agent) syncIPList(ctx context.Context) {
	s := &a.ipList
	info := api.IPListInfo{}
	p := a.ipListPolicy.Load()
	if p != nil {
		info.PolicyVersion, info.Enabled = &p.Version, p.Enabled
	}
	info.OffBy = a.ipListImpossible(ctx)
	if !info.Enabled {
		a.forgetIPList()
	} else if info.OffBy == "" {
		a.downloadIPList(ctx)
	}

	if s.list != nil {
		info.Version, info.IssuedAt = s.list.Version, s.list.IssuedAt
	}
	info.Error = s.refused
	var want *firewall.List
	if info.Enabled && info.OffBy == "" {
		if info.OffBy = a.ipListOff(); info.OffBy == "" {
			want = a.wantedIPList(p)
		}
	}
	loaded, err := a.Firewall.SyncList(ctx, want)
	switch {
	case err != nil && err.Code == firewall.CodeDisabled:
		info.OffBy = err.Message // switched off on this server a moment ago
	case err != nil:
		a.Log.Warn("cannot update the known bad addresses in the firewall", "err", err.Message)
		info.OffBy, s.nextNft = firewall.ReasonNftError, time.Now().Add(ipListRetryNft)
	case loaded != nil:
		info.Loaded, info.IPv4, info.IPv6 = true, loaded.V4, loaded.V6
	}
	a.reportIPList(info)
}

// ipListImpossible returns why this server cannot use the list, whatever the panel says ("" = it can).
func (a *Agent) ipListImpossible(ctx context.Context) string {
	if !a.ipsMayBlock.Load() {
		return blockOffPolicy
	}
	return a.Firewall.AutoOff(ctx)
}

// ipListOff returns why the list must not be in the firewall now.
func (a *Agent) ipListOff() string {
	s, last := &a.ipList, a.contact.Load()
	// Never shorter than two heartbeats, or a healthy server would drop the list in between.
	limit := max(ipListAPITimeout, time.Duration(2*a.getIntervals().Heartbeat+30)*time.Second)
	switch {
	case s.list == nil || a.ipListOffer.Load() == 0:
		// Without an offer the server is not to use a list (any more), for example because the plan ended.
		return ipListOffNone
	case s.list.Expired(a.Client.Now()):
		return ipListOffExpired
	case last == nil || time.Since(*last) > limit:
		return blockOffAPI
	case time.Now().Before(s.nextNft):
		return firewall.ReasonNftError
	}
	return ""
}

// wantedIPList puts the list and the addresses it never applies to together.
func (a *Agent) wantedIPList(p *iplist.Policy) *firewall.List {
	s := &a.ipList
	if time.Since(s.ownAt) >= ipListOwnEvery {
		// Only public ones: private and link-local addresses are never listed, and containers change them all the time.
		s.own, s.ownAt = slices.DeleteFunc(ownAddresses(), func(a netip.Addr) bool { return !a.IsGlobalUnicast() || a.IsPrivate() }), time.Now()
		slices.SortFunc(s.own, netip.Addr.Compare)
	}
	exempt, _ := p.Exempt.Ranges() // validated with the command
	for _, own := range s.own {
		exempt = append(exempt, iplist.AddrRange(own))
	}
	// Behind a proxy of the customer a listed one would take all visitors with it.
	proxies := a.metricsPolicy().TrustedProxies
	for _, proxy := range proxies {
		trusted, _ := iplist.Ranges([]string{proxy}) // validated with policy.toml
		exempt = append(exempt, trusted...)
	}
	id := sha256.Sum256(fmt.Appendf(nil, "%s %d %v %v", p.Version, s.list.Version, s.own, proxies))
	return &firewall.List{ID: hex.EncodeToString(id[:]), Block: s.list.Ranges, Exempt: exempt}
}

// downloadIPList gets the newest list when the API has a newer one.
func (a *Agent) downloadIPList(ctx context.Context) {
	s := &a.ipList
	have := int64(0)
	if s.list != nil {
		have = s.list.Version
	}
	if offer := a.ipListOffer.Load(); offer <= have || time.Now().Before(s.nextLoad) || a.suspended() > 0 {
		return
	}
	s.nextLoad = time.Now().Add(ipListRetry)
	answer, err := a.Client.IPList(ctx, have)
	if err != nil {
		if ctx.Err() == nil {
			a.Log.Warn("cannot download the known bad addresses", "err", err, "retry_in", ipListRetry)
		}
		return
	}
	if answer.State != "update" {
		return
	}
	signed := iplist.Signed{KeyID: answer.KeyID, List: answer.List, Sig: answer.Sig}
	l, lerr := iplist.Open(signed, trust.ListKeys, a.Client.Now())
	if lerr == nil && l.Version < s.highest {
		lerr = &iplist.Error{Code: iplist.ErrOlder, Message: fmt.Sprintf("version %d is older than %d", l.Version, s.highest)}
	}
	if lerr != nil {
		// The list in use stays; it ends by itself when it is too old.
		a.Log.Error("the list of known bad addresses is refused", "code", lerr.Code, "err", lerr.Message)
		s.refused, s.dirty, s.nextLoad = lerr.Code, true, time.Now().Add(ipListRetryWrong)
		return
	}
	s.list, s.highest, s.refused, s.nextLoad, s.dirty = l, l.Version, "", time.Time{}, true
	a.storeIPList(&signed)
	a.Log.Info("known bad addresses updated", "version", l.Version, "ranges", len(l.Ranges))
}

func (a *Agent) storeIPList(signed *iplist.Signed) {
	b, err := json.Marshal(storedIPList{Highest: a.ipList.highest, Signed: signed})
	if err == nil {
		err = fsutil.WriteFileAtomic(a.Paths.IPListFile(), b, 0o600)
	}
	if err != nil {
		a.Log.Warn("cannot store the known bad addresses", "err", err)
		return
	}
	a.ipList.stored = signed != nil
}

// forgetIPList removes the copy of the list while it is switched off; only the number of its version stays.
func (a *Agent) forgetIPList() {
	s := &a.ipList
	s.list, s.refused, s.nextLoad, s.nextNft = nil, "", time.Time{}, time.Time{}
	if s.stored {
		a.storeIPList(nil)
	}
}

// reportIPList keeps the state for the heartbeat and sends one soon when something changed.
func (a *Agent) reportIPList(info api.IPListInfo) {
	a.ipListMu.Lock()
	before := a.ipListNow
	a.ipListNow = info
	a.ipListMu.Unlock()
	s := &a.ipList
	if before.OffBy != info.OffBy || before.Loaded != info.Loaded || before.IPv4 != info.IPv4 || before.IPv6 != info.IPv6 {
		s.dirty = true
		if before.Loaded != info.Loaded || info.Enabled && before.OffBy != info.OffBy {
			a.Log.Info("known bad addresses", "blocked", info.Loaded, "ranges", info.IPv4+info.IPv6, "off_by", info.OffBy)
		}
	}
	if s.dirty && time.Since(s.wokeAt) >= ipListWakeEvery {
		s.dirty, s.wokeAt = false, time.Now()
		signal(a.wakeHeartbeat)
	}
}

func (a *Agent) ipListInfo() *api.IPListInfo {
	a.ipListMu.Lock()
	defer a.ipListMu.Unlock()
	info := a.ipListNow
	return &info
}

// offerIPList notes which list the API has for this server.
func (a *Agent) offerIPList(resp *api.HeartbeatResponse) {
	version := int64(0)
	if resp.IPList != nil {
		version = resp.IPList.Version
	}
	if a.ipListOffer.Swap(version) != version {
		signal(a.wakeIPList)
	}
}

// handleIPList stores the setting from the panel; the loop applies it right away.
func (a *Agent) handleIPList(ctx context.Context, id string, v *command.Validated, startedAt int64) {
	_ = a.state.Update(func(s *state.State) { s.Commands[id] = &state.Command{Status: "started", At: startedAt} })
	res := api.CommandResult{Status: "succeeded", StartedAt: startedAt, FinishedAt: a.Client.Now().Unix(),
		Execution: &api.Execution{Argv: v.Argv}}
	b, err := json.Marshal(storedIPListPolicy{AgentID: a.Config.AgentID, Args: v.Args})
	switch {
	case a.Firewall == nil && v.IPList.Enabled:
		res.Status, res.Error = "failed", &api.CommandError{Code: firewall.CodeUnsupported, Message: "blocking addresses is not supported in user mode"}
	case err == nil:
		err = fsutil.WriteFileAtomic(a.Paths.IPListPolicyFile(), b, 0o600)
	}
	if err != nil {
		a.Log.Warn("cannot store the setting of the known bad addresses", "id", id, "err", err)
		res.Status, res.Error = "failed", &api.CommandError{Code: command.CodeExecError, Message: "the setting could not be stored on the server"}
	}
	if res.Error == nil {
		a.ipListPolicy.Store(v.IPList)
		res.Result, _ = json.Marshal(map[string]any{"enabled": v.IPList.Enabled, "version": v.IPList.Version})
		a.Log.Info("setting of the known bad addresses stored", "id", id, "enabled", v.IPList.Enabled, "version", v.IPList.Version)
	}
	a.finish(ctx, id, res)
	signal(a.wakeIPList)
	signal(a.wakeHeartbeat)
}

// IPListLocal is what the local files say about the list of known bad addresses (`towerhound-agent firewall status`).
type IPListLocal struct {
	Enabled  bool            `json:"enabled"`
	Applies  bool            `json:"applies"` // in the kernel right now
	Version  int64           `json:"version,omitempty"`
	IssuedAt int64           `json:"issued_at,omitempty"`
	Expired  bool            `json:"expired,omitempty"`
	Ranges   int             `json:"ranges"`
	Sources  []iplist.Source `json:"sources,omitempty"`
}

// ReadIPList reads the setting and the list from the local files; whether the kernel applies it is not in them.
func ReadIPList(paths config.Paths) IPListLocal {
	var out IPListLocal
	cfg, err := config.LoadAgent(paths.AgentFile())
	if err != nil {
		return out
	}
	if b, err := os.ReadFile(paths.IPListPolicyFile()); err == nil {
		p, err := parseStoredIPList(b, cfg.AgentID)
		out.Enabled = err == nil && p != nil && p.Enabled
	}
	var f storedIPList
	b, err := os.ReadFile(paths.IPListFile())
	if !out.Enabled || err != nil || json.Unmarshal(b, &f) != nil || f.Signed == nil {
		return out
	}
	if l, err := iplist.Open(*f.Signed, trust.ListKeys, time.Now()); err == nil {
		out.Version, out.IssuedAt, out.Expired, out.Ranges, out.Sources = l.Version, l.IssuedAt, l.Expired(time.Now()), len(l.Ranges), l.Sources
	}
	return out
}
