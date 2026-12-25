package agent

import (
	"context"
	"slices"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/ips"
)

// ---- blocking attacking addresses (protocol §18.7) ----
//
// The scoring engine decides, this file brings its list into the firewall and takes it out again: when blocking is
// switched off in the panel or on the server, when the API cannot be reached any more, and when the agent stops. The
// list is always empty after a start.

const (
	blockPollEvery  = 5 * time.Second // the logs are read more often while addresses are blocked
	blockRefresh    = firewall.AutoLease / 3
	blockRetry      = time.Minute // after nft failed
	blockWakeEvery  = 30 * time.Second
	webPortsRefresh = time.Minute
)

// Reasons nobody can be blocked besides those of the firewall (api.IPSBlocking.OffBy).
const (
	blockOffPolicy = "policy"
	blockOffPorts  = "web_ports"
	blockOffAPI    = "api_unreachable"
)

// webServers are the only programs a port may be closed for. Anything else that answers on it may be the way in for the
// administrator: SSH, a hosting panel, a VPN, or a program that tells SSH and HTTPS apart (sslh, HAProxy).
var webServers = []string{"nginx", "apache2", "httpd", "httpd-prefork", "httpd-worker", "httpd-event", "litespeed", "lshttpd", "openlitespeed", "caddy", "lighttpd"}

func (a *Agent) blocking() bool {
	p := a.ipsPolicy.Load()
	return p != nil && p.Mode == ips.ModeBlock && a.ipsDisabledBy() == ""
}

// blockablePorts returns the web ports that only web servers answer on.
func (a *Agent) blockablePorts(ctx context.Context) []firewall.AutoPort {
	a.webPortsMu.Lock()
	defer a.webPortsMu.Unlock()
	if a.webPortsAt.IsZero() || time.Since(a.webPortsAt) >= webPortsRefresh {
		a.webPorts, a.webPortsAt = nil, time.Now()
		for _, p := range firewall.AutoPorts {
			owners := a.MetricsHost.PortOwners(p.Protocol, p.Port)
			if slices.ContainsFunc(owners, func(n string) bool { return !slices.Contains(webServers, n) }) ||
				slices.Contains(owners, "nginx") && a.nginxPasses(ctx, p) {
				continue
			}
			if p.Protocol == "udp" && !slices.Contains(a.webPorts, firewall.AutoPort{Protocol: "tcp", Port: p.Port}) {
				continue // HTTP/3 alone is not worth a block
			}
			a.webPorts = append(a.webPorts, p)
		}
	}
	return a.webPorts
}

// nginxPasses reports whether nginx hands the connections of a port to another program without looking into them
// (stream), or its configuration cannot be read. The caller holds webPortsMu.
func (a *Agent) nginxPasses(ctx context.Context, p firewall.AutoPort) bool {
	if a.streamAt.IsZero() || time.Since(a.streamAt) >= accesslog.DiscoverEvery {
		ports := make([]accesslog.WebPort, len(firewall.AutoPorts))
		for i, p := range firewall.AutoPorts {
			ports[i] = accesslog.WebPort(p)
		}
		a.streamAt = time.Time{}
		stream, known := a.discoverer().NginxStreamPorts(ctx, ports)
		if !known {
			return true
		}
		a.streamPorts, a.streamAt = stream, time.Now()
	}
	return slices.Contains(a.streamPorts, accesslog.WebPort(p))
}

// blockingImpossible returns why this server cannot block addresses in any mode ("" = it can).
func (a *Agent) blockingImpossible(ctx context.Context) string {
	if a.Firewall == nil {
		return firewall.ReasonUserMode
	}
	if !a.ipsMayBlock.Load() {
		return blockOffPolicy
	}
	if r := a.Firewall.AutoOff(ctx); r != "" {
		return r
	}
	if len(a.blockablePorts(ctx)) == 0 {
		return blockOffPorts
	}
	return ""
}

// apiLost reports whether the API did not answer for longer than the policy allows. Whoever is blocked could not be
// let in from the panel then, and a block may be the reason.
func (a *Agent) apiLost() bool {
	p, last := a.ipsPolicy.Load(), a.contact.Load()
	if p == nil || p.Blocking == nil {
		return false
	}
	// Never shorter than two heartbeats, or a healthy server would be let go in between.
	limit := max(time.Duration(p.Blocking.APITimeout)*time.Second, time.Duration(2*a.getIntervals().Heartbeat+30)*time.Second)
	return last == nil || time.Since(*last) > limit
}

// blockingOff returns why nobody is blocked now.
func (a *Agent) blockingOff(ctx context.Context) string {
	if r := a.blockingImpossible(ctx); r != "" || !a.blocking() {
		return r
	}
	if a.apiLost() {
		return blockOffAPI
	}
	return ""
}

// holdBlocking lets everybody in again when something is in the way of blocking. Traffic loop only.
func (a *Agent) holdBlocking(ctx context.Context) {
	if a.ips == nil || !a.blocking() {
		return
	}
	why := a.blockingOff(ctx)
	if why == "" && !a.ipsLoadFailed.IsZero() {
		if time.Since(a.ipsLoadFailed) < blockRetry {
			why = firewall.CodeNft
		} else {
			a.ipsLoadFailed = time.Time{}
		}
	}
	a.ips.Hold(why)
}

// syncBlocked brings the firewall in line with the engine's list. Traffic loop only.
func (a *Agent) syncBlocked(ctx context.Context) {
	if a.ips == nil || a.Firewall == nil {
		return
	}
	list, version := a.ips.Blocked()
	ports := a.ipsPorts
	if len(list) > 0 {
		ports = slices.Clone(a.blockablePorts(ctx))
	}
	changed := version != a.ipsLoaded
	if !changed && (len(list) == 0 || slices.Equal(ports, a.ipsPorts) && time.Since(a.ipsLoadedAt) < blockRefresh) {
		return
	}
	entries := make([]firewall.AutoEntry, 0, len(list))
	for source, until := range list {
		entries = append(entries, firewall.AutoEntry{Source: source, Until: until})
	}
	if err := a.Firewall.LoadAuto(ctx, entries, ports); err != nil {
		a.Log.Warn("cannot update the blocked addresses", "code", err.Code, "err", err.Message)
		if len(entries) > 0 {
			a.ipsLoadFailed = time.Now()
			a.ips.Hold(firewall.CodeNft)
		}
		return // the version is not stored: the next round tries again, with the then empty list
	}
	before := a.ipsListed
	a.ipsLoaded, a.ipsLoadedAt, a.ipsPorts, a.ipsListed = version, time.Now(), ports, len(entries)
	if !changed || len(entries)+before == 0 {
		return
	}
	a.Log.Info("blocked addresses updated", "addresses", len(entries))
	if time.Since(a.ipsWokeAt) >= blockWakeEvery {
		// The panel shows it soon, and the answer proves that the API is still within reach.
		a.ipsWokeAt = time.Now()
		signal(a.wakeHeartbeat)
	}
}

// unblockAll empties the list when the agent stops.
func (a *Agent) unblockAll() {
	if a.Firewall == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.Firewall.LoadAuto(ctx, nil, nil); err != nil {
		a.Log.Error("cannot remove the blocked addresses; the kernel does it within minutes", "err", err.Message)
	}
}

func (a *Agent) blockingInfo(ctx context.Context, st ips.Status) api.IPSBlocking {
	info := api.IPSBlocking{OffBy: a.blockingOff(ctx), BreakerAt: st.BreakerAt}
	if st.Mode == ips.ModeBlock {
		info.Listed = st.Active
	}
	return info
}
