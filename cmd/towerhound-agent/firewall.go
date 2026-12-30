package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/agent"
	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
)

// cached returns fn's value, computed at most once per ttl.
func cached[T any](ttl time.Duration, fn func(context.Context) T) func(context.Context) T {
	var (
		mu  sync.Mutex
		at  time.Time
		val T
	)
	return func(ctx context.Context) T {
		mu.Lock()
		defer mu.Unlock()
		if at.IsZero() || time.Since(at) > ttl {
			val, at = fn(ctx), time.Now()
		}
		return val
	}
}

// firewallManager builds the port access rule manager (agent protocol §17). fetch downloads country lists; nil in
// the local commands, which never need them.
func firewallManager(paths config.Paths, fetch func(ctx context.Context, version, cc string) ([]byte, error), log *slog.Logger) *firewall.Manager {
	bin := firewall.FindNft()
	nft := firewall.Exec{Bin: bin}
	self, err := os.Executable()
	if err != nil {
		self = update.InstalledBinPath()
	}
	return &firewall.Manager{
		Dir:   filepath.Join(paths.StateDir, "firewall"),
		NFT:   nft,
		Timer: firewall.SystemdTimer{},
		GuardArgv: func(rev int64, stage string) []string {
			return []string{self, "--config-dir", paths.ConfigDir, "--state-dir", paths.StateDir,
				"firewall", "guard", "--revision", strconv.FormatInt(rev, 10), "--stage", stage}
		},
		FetchGeo: fetch,
		Disabled: func() string {
			if !policy.Load(paths.PolicyFile()).FirewallEnabled {
				return firewall.ReasonPolicy
			}
			return ""
		},
		Unsupported: cached(10*time.Minute, func(ctx context.Context) string {
			switch {
			case config.UserMode():
				return firewall.ReasonUserMode
			case bin == "":
				return firewall.ReasonNftMissing
			case !firewall.KernelSupported(hostinfo.KernelRelease()):
				return firewall.ReasonOldKernel
			case firewall.SystemdRun() == "":
				return firewall.ReasonNoSystemd
			case nft.Usable(ctx) != nil:
				return firewall.ReasonNoNfTables
			}
			return ""
		}),
		HostFirewalls: cached(10*time.Minute, func(ctx context.Context) []firewall.HostFirewall {
			return firewall.DetectHostFirewalls(ctx, "", firewall.SystemctlActive)
		}),
		Version: cached(time.Hour, func(ctx context.Context) string {
			v, _ := nft.Version(ctx)
			return v
		}),
		Log: log,
	}
}

const firewallUsage = `usage: towerhound-agent firewall status [--json]
       towerhound-agent firewall off     remove the TowerHound rules and every blocked address (attacking and known
                                        bad ones), and keep them off until "firewall on"
       towerhound-agent firewall on      allow the confirmed rules again (the agent loads them within seconds)
       towerhound-agent firewall guard --revision N --stage auto|user   (internal: run by the rollback timer)`

func cmdFirewall(ctx context.Context, paths config.Paths, args []string, stdout, stderr io.Writer, log *slog.Logger) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, firewallUsage)
		return 2
	}
	m := firewallManager(paths, nil, log)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	switch args[0] {
	case "status":
		fs := flag.NewFlagSet("firewall status", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "JSON output")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
			fmt.Fprintln(stderr, firewallUsage)
			return 2
		}
		info, _ := m.Info(ctx)
		list := agent.ReadIPList(paths)
		if list.Enabled && info.Supported {
			list.Applies, _ = m.NFT.ListApplies(ctx)
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(struct {
				*api.FirewallInfo
				IPList agent.IPListLocal `json:"ip_list"`
			}{info, list})
			return 0
		}
		printFirewall(stdout, info)
		if info.Supported {
			printIPList(stdout, info, list)
		}
		return 0
	case "off", "on":
		if len(args) > 1 {
			fmt.Fprintln(stderr, firewallUsage)
			return 2
		}
		if r := m.Unsupported(ctx); r != "" {
			fmt.Fprintf(stderr, "port access rules are not supported here (%s)\n", r)
			return 1
		}
		if args[0] == "off" {
			if err := m.Off(ctx); err != nil {
				fmt.Fprintf(stderr, "firewall off failed: %v\n", err)
				return 1
			}
			fmt.Fprintln(stdout, "TowerHound rules and blocked addresses removed (tables inet towerhound, inet towerhound_auto and inet towerhound_list). They stay off until `towerhound-agent firewall on`.")
			return 0
		}
		if err := m.On(); err != nil {
			fmt.Fprintf(stderr, "firewall on failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "TowerHound rules allowed again; the agent loads the confirmed rules within a few seconds.")
		return 0
	case "guard":
		fs := flag.NewFlagSet("firewall guard", flag.ContinueOnError)
		fs.SetOutput(stderr)
		rev := fs.Int64("revision", 0, "revision that must have been confirmed")
		stage := fs.String("stage", "", "auto|user")
		if err := fs.Parse(args[1:]); err != nil || *rev < 1 || (*stage != firewall.StageAuto && *stage != firewall.StageUser) || fs.NArg() > 0 {
			fmt.Fprintln(stderr, firewallUsage)
			return 2
		}
		msg, err := m.Guard(ctx, *rev, *stage)
		if err != nil {
			log.Error("firewall guard failed", "revision", *rev, "stage", *stage, "err", err)
			return 1
		}
		log.Info("firewall guard: "+msg, "revision", *rev, "stage", *stage)
		return 0
	}
	fmt.Fprintln(stderr, firewallUsage)
	return 2
}

func printFirewall(w io.Writer, info *api.FirewallInfo) {
	if !info.Supported {
		fmt.Fprintf(w, "Port access rules: not supported on this server (%s)\n", info.Reason)
		return
	}
	state := "no rules"
	switch {
	case info.DisabledBy == firewall.ReasonLocal:
		state = "switched off locally (towerhound-agent firewall off)"
	case info.DisabledBy == firewall.ReasonPolicy:
		state = "switched off in policy.toml"
	case info.Pending != nil:
		p := info.Pending
		state = fmt.Sprintf("revision %d loaded, waiting for confirmation", p.Revision)
		deadline := p.AutoDeadline
		if p.AutoOK {
			deadline = p.UserDeadline
		}
		if deadline > 0 {
			state += fmt.Sprintf(" (rolled back in %s unless confirmed)", time.Until(time.Unix(deadline, 0)).Round(time.Second))
		}
	case info.ConfirmedRevision != nil:
		state = fmt.Sprintf("revision %d confirmed", *info.ConfirmedRevision)
	}
	fmt.Fprintf(w, "Port access rules: %s\n", state)
	fmt.Fprintf(w, "  Table:          inet towerhound %s\n", map[bool]string{true: "loaded", false: "not loaded"}[info.TablePresent])
	fmt.Fprintf(w, "  Elements:       %d IPv4, %d IPv6 ranges\n", info.Elements.IPv4, info.Elements.IPv6)
	if info.Drift.Count > 0 {
		fmt.Fprintf(w, "  Restored:       %d times after being removed or changed (last: %s, %s)\n", info.Drift.Count,
			info.Drift.LastReason, time.Unix(info.Drift.LastAt, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	for _, h := range info.HostFirewalls {
		fmt.Fprintf(w, "  Host firewall:  %s (%s)\n", h.Name, map[bool]string{true: "active", false: "inactive"}[h.Active])
	}
	fmt.Fprintf(w, "  nft:            %s\n", info.Version)
}

// printIPList says whether the known bad addresses are blocked. The licences of the lists want their sources to be named.
func printIPList(w io.Writer, info *api.FirewallInfo, l agent.IPListLocal) {
	if !l.Enabled {
		fmt.Fprintln(w, "Known bad addresses: off")
		return
	}
	date := time.Unix(l.IssuedAt, 0).UTC().Format("2006-01-02")
	switch {
	case info.DisabledBy != "":
		fmt.Fprintln(w, "Known bad addresses: not blocked, the firewall is switched off here")
	case l.Version == 0:
		fmt.Fprintln(w, "Known bad addresses: on, but no list was received yet")
	case l.Expired:
		fmt.Fprintf(w, "Known bad addresses: not blocked, the list of %s is too old\n", date)
	case !l.Applies:
		fmt.Fprintf(w, "Known bad addresses: on, but not blocked right now; the agent is stopped, has no contact with TowerHound or starts (list of %s)\n", date)
	default:
		fmt.Fprintf(w, "Known bad addresses: on, list of %s with %d ranges (table inet %s)\n", date, l.Ranges, firewall.ListTableName)
	}
	for _, s := range l.Sources {
		fmt.Fprintf(w, "  Source:         %s, %s (%s)\n", s.Name, s.URL, s.Notice)
	}
}
