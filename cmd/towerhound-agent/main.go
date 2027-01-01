// towerhound-agent: the TowerHound server agent. Commands: enroll, run, supervise, status, scanner ensure,
// service install|restart, update guard, uninstall, version.
//
// The agent only makes outbound HTTPS connections; it never listens on any port.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/agent"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/engine"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/packages"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/supervise"
	"github.com/TowerHound/TowerHound_Agent/internal/system"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
	"github.com/TowerHound/TowerHound_Agent/internal/version"
)

const usage = `Usage: towerhound-agent [global flags] <command> [flags]

Commands:
  enroll --token th_enr_…   Generate a key pair and enroll this server in the panel
         [--reinstall] [--api-url URL] [--proxy URL]
  run                       Heartbeat, command polling, scan collection and server health metrics loops (started by
                            systemd, or by supervise in user mode)
  supervise                 User mode: run every minute from the crontab; starts the agent if it is not running and
                            rolls back a self-update that did not complete a heartbeat
  status [--json]           Local status (does not contact the API)
  scanner ensure            Install, upgrade (below the supported minimum) and configure the scanner engine
         [--no-upgrade] [--bundle FILE]
  service install           Write the systemd unit (/etc/systemd/system/towerhound-agent.service) and reload systemd;
                            in user mode write the crontab entry instead
  service restart           Restart the agent (systemctl restart, or stop and start the user-mode agent)
  update guard --version V  Internal: run after a self-update (systemd timer, or supervise in user mode); rolls back
                            to the previous binary if version V has not completed a heartbeat
  firewall status [--json]  Port access rules (IP / country) chosen in the panel: state of the nftables table
                            inet towerhound, pending confirmation, host firewalls
  firewall off | on         Emergency switch: remove the TowerHound rules and every blocked address (attacking and
                            known bad ones) and keep them off until "firewall on"
  firewall guard ...        Internal: run by the rollback timer after new rules were loaded
  packages-worker           Internal: started by the agent in a restricted process to preview package updates
  system-worker             Internal: started by the agent in a restricted process to read the packages of the system
  uninstall --yes           Remove from the panel (deregister), delete agent files, the systemd unit, the installed
         [--keep-scanner]   binary and the scanner engine if the agent installed it (a non-empty quarantine is
                            copied to /var/backups/towerhound first)
  version                   Print version

Global flags:
  --config-dir DIR   (default /etc/towerhound, env TOWERHOUND_CONFIG_DIR)
  --state-dir DIR    (default /var/lib/towerhound, env TOWERHOUND_STATE_DIR)
  --log-level LEVEL  debug|info|warn|error (env TOWERHOUND_LOG_LEVEL)

User mode: run without root (shared hosting), the agent keeps everything under ~/.towerhound (config in etc/, state
in var/, binary in bin/, scanner engine in scanner/), runs from the user's crontab instead of systemd and scans only
the user's home directory.

Exit codes: 0 success, 1 error, 2 usage error, 78 server removed from the panel (agent_revoked).
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func run(args []string, stdout, stderr io.Writer) int {
	g := flag.NewFlagSet("towerhound-agent", flag.ContinueOnError)
	g.SetOutput(stderr)
	g.Usage = func() { fmt.Fprint(stderr, usage) }
	paths, defaults := config.Paths{}, config.DefaultPaths()
	g.StringVar(&paths.ConfigDir, "config-dir", envOr("TOWERHOUND_CONFIG_DIR", defaults.ConfigDir), "")
	g.StringVar(&paths.StateDir, "state-dir", envOr("TOWERHOUND_STATE_DIR", defaults.StateDir), "")
	level := g.String("log-level", envOr("TOWERHOUND_LOG_LEVEL", "info"), "")
	if err := g.Parse(args); err != nil {
		return 2
	}
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(*level)); err != nil {
		fmt.Fprintf(stderr, "invalid --log-level %q\n", *level)
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: lv}))
	rest := g.Args()
	if len(rest) == 1 && rest[0] == packages.WorkerCommand {
		return packages.RunWorker(os.Stdin, stdout, stderr)
	}
	if len(rest) == 1 && rest[0] == system.WorkerCommand {
		return system.RunWorker(os.Stdin, stdout, stderr, packages.Pools)
	}
	if len(rest) == 0 {
		g.Usage()
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd, cargs := rest[0], rest[1:]
	switch cmd {
	case "version", "--version", "-v":
		dev := ""
		if trust.Dev {
			dev = " (dev build: test keys embedded)"
		}
		fmt.Fprintf(stdout, "%s%s\n", version.UserAgent(), dev)
		return 0
	case "enroll":
		return cmdEnroll(ctx, paths, cargs, stdout, stderr, log)
	case "run":
		return cmdRun(ctx, paths, cargs, stderr, log)
	case "supervise":
		return cmdSupervise(ctx, paths, cargs, stderr, *level)
	case "status":
		return cmdStatus(paths, cargs, stdout, stderr)
	case "scanner":
		return cmdScanner(ctx, paths, cargs, stdout, stderr, log)
	case "service":
		return cmdService(ctx, paths, cargs, stdout, stderr, log)
	case "update":
		return cmdUpdate(ctx, paths, cargs, stderr, log)
	case "firewall":
		return cmdFirewall(ctx, paths, cargs, stdout, stderr, log)
	case "uninstall":
		return cmdUninstall(ctx, paths, cargs, stdout, stderr, log)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
	return 2
}

func cmdEnroll(ctx context.Context, paths config.Paths, args []string, stdout, stderr io.Writer, log *slog.Logger) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o agent.EnrollOptions
	fs.StringVar(&o.Token, "token", "", "enrollment token (th_enr_…)")
	fs.StringVar(&o.APIURL, "api-url", "", "API base URL (default "+config.DefaultAPIURL+")")
	fs.StringVar(&o.Proxy, "proxy", "", "HTTPS proxy")
	fs.BoolVar(&o.Reinstall, "reinstall", false, "replace this machine's existing enrollment")
	if err := fs.Parse(args); err != nil || o.Token == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: towerhound-agent enroll --token th_enr_… [--reinstall] [--api-url URL] [--proxy URL]")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	resp, _, err := agent.Enroll(ctx, paths, o, probe(paths), scanner.Engine{}, log)
	if err != nil {
		fmt.Fprintf(stderr, "enrollment failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Server enrolled.\n  agent_id:     %s\n  server:       %s\n  organization: %s\n  key:          %s\n  config:       %s\n",
		resp.AgentID, resp.Server.Name, resp.Server.Organization.Name, resp.KeyFingerprint, paths.AgentFile())
	return 0
}

// probe reads the host; in user mode the user's home is the only built-in scan root and part of the identity.
func probe(paths config.Paths) hostinfo.Probe {
	p := hostinfo.Probe{MachineIDFile: paths.MachineIDFile()}
	if config.UserMode() {
		p.Home, p.UID = config.HomeDir(), os.Getuid()
	}
	return p
}

// service is the init system the agent runs under: systemd, or the crontab supervisor in user mode.
func service(paths config.Paths, log *slog.Logger) update.Service {
	if config.UserMode() {
		return supervise.Service{Supervisor: agent.UserSupervisor(paths, log)}
	}
	return update.Systemd{}
}

func loadRuntime(paths config.Paths, log *slog.Logger) (*config.Agent, *identity.Key, error) {
	cfg, err := config.LoadAgent(paths.AgentFile())
	if err != nil {
		return nil, nil, err
	}
	if !cfg.Enrolled() {
		return nil, nil, config.ErrNotEnrolled
	}
	key, err := identity.Load(paths.KeyFile())
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read agent key: %w", err)
	}
	return cfg, key, nil
}

func cmdRun(ctx context.Context, paths config.Paths, args []string, stderr io.Writer, log *slog.Logger) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "usage: towerhound-agent run")
		return 2
	}
	if config.UserMode() {
		// One agent per user: the supervisor (and a manual `run`) find the lock taken while an agent is running.
		lock, ok, err := supervise.AcquireRunLock(paths.StateDir)
		if err != nil {
			log.Error("failed to start", "err", err)
			return 1
		}
		if !ok {
			log.Info("another agent process is already running; exiting")
			return 0
		}
		defer lock.Release()
	}
	cfg, key, err := loadRuntime(paths, log)
	if err != nil {
		log.Error("failed to start", "err", err)
		return 1
	}
	client, err := agent.NewClient(cfg, key, nil, log)
	if err != nil {
		log.Error("failed to start", "err", err)
		return 1
	}
	if err := paths.EnsureDirs(); err != nil {
		log.Error("cannot create directories", "err", err)
		return 1
	}
	httpc, err := update.NewHTTPClient(cfg.Proxy)
	if err != nil {
		log.Error("failed to start", "err", err)
		return 1
	}
	a := &agent.Agent{
		Paths: paths, Config: cfg, Client: client,
		Engine:      scanner.Engine{Dir: cfg.ScannerDir, BinPath: cfg.ScannerBin},
		Probe:       probe(paths),
		CommandKeys: trust.CommandKeys, Log: log,
		Updater: &update.Updater{
			StateDir: paths.StateDir, Keys: trust.ReleaseKeys, Current: version.Version, AutoUpdate: cfg.AutoUpdate,
			HTTP: httpc, Service: service(paths, log), Log: log,
			GuardArgs: []string{"--config-dir", paths.ConfigDir, "--state-dir", paths.StateDir},
		},
	}
	// Transient scopes need root (systemd refuses them to other users without interactive authentication).
	if os.Geteuid() == 0 && (update.Systemd{}).Managed() {
		a.CommandScope = func(id string, background bool, argv []string) []string {
			return update.Systemd{}.ScopeArgv("towerhound-command-"+strings.ToLower(id), background, argv)
		}
	}
	if config.UserMode() {
		a.SiteBlocks = agent.SiteBlocker(paths, log)
	} else {
		a.Firewall = firewallManager(paths, client.FirewallGeo, log)
	}
	if err := a.Run(ctx); errors.Is(err, agent.ErrRevoked) {
		return agent.ExitRevoked
	} else if errors.Is(err, agent.ErrRestartForUpdate) {
		if config.UserMode() {
			// No systemd to restart us: replace this process with the updated binary (the run lock is close-on-exec
			// and passes to it). If that fails, the next supervise run starts it.
			bin := update.InstalledBinPath()
			log.Info("starting the updated binary", "path", bin)
			argv := []string{bin, "--config-dir", paths.ConfigDir, "--state-dir", paths.StateDir, "run"}
			err := syscall.Exec(bin, argv, os.Environ())
			log.Error("cannot start the updated binary; the supervisor starts it within a minute", "err", err)
			return 0
		}
		log.Info("exiting so that systemd starts the updated binary")
		return 0
	} else if err != nil {
		log.Error("agent stopped with error", "err", err)
		return 1
	}
	log.Info("agent stopped")
	return 0
}

// cmdSupervise is the user-mode crontab job. It always exits 0 once started (errors go to the agent log): a non-zero
// exit would make the crontab line run the previous binary's supervise as well.
func cmdSupervise(ctx context.Context, paths config.Paths, args []string, stderr io.Writer, level string) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "usage: towerhound-agent supervise")
		return 2
	}
	if !config.UserMode() {
		fmt.Fprintln(stderr, "supervise is for user mode (agent without root); as root the agent runs as the towerhound-agent systemd service")
		return 2
	}
	if err := os.MkdirAll(paths.StateDir, 0o700); err != nil {
		fmt.Fprintf(stderr, "cannot create %s: %v\n", paths.StateDir, err)
		return 0
	}
	sup := agent.UserSupervisor(paths, nil)
	out, err := os.OpenFile(sup.LogFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintf(stderr, "cannot open %s: %v\n", sup.LogFile(), err)
		return 0
	}
	defer out.Close()
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(level))
	sup.Log = slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: lv})).With("component", "supervise")
	cfg, err := config.LoadAgent(paths.AgentFile())
	if err != nil {
		sup.Log.Error("cannot read the configuration", "err", err)
		return 0
	}
	_, revErr := os.Stat(paths.RevokedFile())
	if err := sup.Tick(ctx, cfg.Enrolled(), revErr == nil); err != nil {
		sup.Log.Error("supervise", "err", err)
	}
	return 0
}

func cmdStatus(paths config.Paths, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	si, err := agent.Status(paths, trust.Dev)
	if err != nil {
		fmt.Fprintf(stderr, "cannot read status: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(si)
		return 0
	}
	ts := func(u int64) string {
		if u == 0 {
			return "—"
		}
		t := time.Unix(u, 0)
		return fmt.Sprintf("%s (%s ago)", t.UTC().Format("2006-01-02 15:04:05 UTC"), time.Since(t).Round(time.Second))
	}
	or := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	fmt.Fprintf(stdout, "TowerHound agent %s\n", si.Version)
	if si.DevBuild {
		fmt.Fprintln(stdout, "  WARNING: dev build (test keys embedded) — do not use in production")
	}
	if si.UserMode {
		fmt.Fprintln(stdout, "  Mode:         user (no root): runs from the crontab, scans this user's home directory only")
	}
	if !si.Enrolled {
		fmt.Fprintln(stdout, "  Enrollment:   none (run `towerhound-agent enroll --token ...`)")
	} else {
		fmt.Fprintf(stdout, "  agent_id:     %s\n  Server:       %s / %s\n", si.AgentID, or(si.ServerName, "?"), or(si.Organization, "?"))
	}
	fmt.Fprintf(stdout, "  API:          %s\n", si.APIURL)
	fmt.Fprintf(stdout, "  Key:          %s\n", or(si.KeyFingerprint, or(si.KeyError, "none")))
	if si.Revoked != "" {
		fmt.Fprintf(stdout, "  REVOKED:      %s\n", si.Revoked)
	}
	pol := "no local restriction (command mode set in the panel)"
	if si.LocalPolicy {
		pol = "policy.toml " + si.Policy.Mode + " [" + strings.Join(si.Policy.Allow, ", ") + "]"
		if si.Policy.Error != "" {
			pol += " — " + si.Policy.Error
		}
	}
	fmt.Fprintf(stdout, "  Policy:       %s\n", pol)
	// The engine's install path is not shown: it is an implementation detail of the scanner engine.
	scannerState := "not installed (run `towerhound-agent scanner ensure`)"
	if si.ScannerAvailable {
		scannerState = "installed"
		if si.ScannerVersion != "" {
			scannerState += " (" + si.ScannerVersion + ")"
		}
	}
	fmt.Fprintf(stdout, "  Scanner:      %s\n", scannerState)
	fmt.Fprintf(stdout, "  Heartbeat:    %s\n", ts(si.LastHeartbeatAt))
	if si.LastHeartbeatErr != "" {
		fmt.Fprintf(stdout, "  Last error:   %s\n", si.LastHeartbeatErr)
	}
	if si.UpdatePending != nil {
		fmt.Fprintf(stdout, "  Update:       %s installed at %s, waiting for its first heartbeat\n", si.UpdatePending.Version, ts(si.UpdatePending.InstalledAt))
	} else if la := si.UpdateLastAttempt; la != nil {
		msg := ""
		if la.Error != nil {
			msg = " — " + *la.Error
		}
		fmt.Fprintf(stdout, "  Last update:  %s %s at %s%s\n", la.Version, la.Result, ts(la.At), msg)
	}
	fmt.Fprintf(stdout, "  Last ingest:  %s\n  Reports:      %d delivered\n  Spool:        %d pending (%d bytes), %d rejected\n",
		ts(si.LastIngestAt), si.ReportsSent, si.Spool.PendingBatches, si.Spool.Bytes, si.Spool.RejectedBatches)
	plan := "defaults"
	if si.MetricsPlanSHA256 != "" {
		plan = "plan " + si.MetricsPlanSHA256[:12]
	}
	switch ml := si.MetricsLocal; {
	case !ml.Enabled:
		plan = "switched off in policy.toml"
	case !ml.Services:
		plan += ", services switched off in policy.toml"
	case len(ml.ExcludeServices) > 0:
		plan += ", services excluded in policy.toml [" + strings.Join(ml.ExcludeServices, ", ") + "]"
	}
	fmt.Fprintf(stdout, "  Metrics:      %s, %d batches pending (%d bytes)\n", plan, si.MetricsPending, si.MetricsPendingSize)
	fmt.Fprintf(stdout, "  Attack scoring: %s\n", si.AttackScoring)
	fmt.Fprintf(stdout, "  Real-time:    %s\n", si.Realtime)
	if si.UserMode {
		fmt.Fprintf(stdout, "  Site blocks:  %s\n", si.SiteBlocks)
	}
	return 0
}

// bundleOptions reads --bundle FILE (the hash is still checked against engine.lock); nil means the embedded bundle.
// The raw setup output goes to setupOut, not to the terminal.
func bundleOptions(file string, setupOut io.Writer) (engine.Options, error) {
	o := engine.Options{Stderr: setupOut}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return o, err
		}
		o.Bundle = b
	}
	return o, nil
}

// openSetupLog truncates and opens the scanner engine setup log under the state directory.
func openSetupLog(paths config.Paths) (*os.File, error) {
	if err := os.MkdirAll(paths.StateDir, 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(paths.ScannerSetupLog(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
}

func cmdScanner(ctx context.Context, paths config.Paths, args []string, stdout, stderr io.Writer, log *slog.Logger) int {
	const use = "usage: towerhound-agent scanner ensure [--no-upgrade] [--bundle FILE]"
	if len(args) == 0 || args[0] != "ensure" {
		fmt.Fprintln(stderr, use)
		return 2
	}
	fs := flag.NewFlagSet("scanner ensure", flag.ContinueOnError)
	fs.SetOutput(stderr)
	noUpgrade := fs.Bool("no-upgrade", false, "fail instead of upgrading an engine older than the supported minimum")
	bundle := fs.String("bundle", "", "bundle file instead of the embedded one (must match the pinned hash)")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, use)
		return 2
	}
	setupOut, err := openSetupLog(paths)
	if err != nil {
		fmt.Fprintf(stderr, "cannot open the setup log: %v\n", err)
		return 1
	}
	defer setupOut.Close()
	o, err := bundleOptions(*bundle, setupOut)
	if err != nil {
		fmt.Fprintf(stderr, "cannot read bundle: %v\n", err)
		return 1
	}
	res, err := agent.EnsureScanner(ctx, paths, o, *noUpgrade, log)
	if err != nil {
		fmt.Fprintf(stderr, "scanner ensure failed: %v\n  setup output: %s\n", err, paths.ScannerSetupLog())
		return 1
	}
	prev := "none"
	if res.PreviousVersion != nil {
		prev = *res.PreviousVersion
	}
	fmt.Fprintf(stdout, "Scanner engine %s: %s (previous: %s, minimum: %s)\n", res.Version, res.Action, prev, engine.Pinned().Version)
	for k, c := range res.SettingsChanged {
		fmt.Fprintf(stdout, "  setting %s: %q -> %q\n", k, c.From, c.To)
	}
	if res.MonitorService != "" && res.MonitorService != "unchanged" {
		fmt.Fprintf(stdout, "  engine monitor service: %s\n", strings.ReplaceAll(res.MonitorService, "_", " "))
	}
	if w := agent.ScanFixWarning(res); w != "" {
		fmt.Fprintf(stdout, "  warning: %s\n", w)
	}
	fmt.Fprintf(stdout, "  config:      %s\n", paths.AgentFile())
	return 0
}

func cmdUninstall(ctx context.Context, paths config.Paths, args []string, stdout, stderr io.Writer, log *slog.Logger) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	yes := fs.Bool("yes", false, "confirm")
	keep := fs.Bool("keep-scanner", false, "keep the scanner engine even if the agent installed it")
	bundle := fs.String("bundle", "", "bundle file used to remove the engine (builds without the embedded bundle)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*yes {
		fmt.Fprintf(stderr, "This removes the server from the panel and deletes the agent files under %s and %s.\n"+
			"The scanner engine is removed too if the agent installed it (--keep-scanner keeps it); a non-empty quarantine\n"+
			"is copied to %s first. To confirm: towerhound-agent uninstall --yes\n", paths.ConfigDir, paths.StateDir, agent.QuarantineBackupDir())
		return 2
	}
	setupOut, err := openSetupLog(paths)
	if err != nil {
		fmt.Fprintf(stderr, "cannot open the setup log: %v\n", err)
		return 1
	}
	defer setupOut.Close()
	o, err := bundleOptions(*bundle, setupOut)
	if err != nil {
		fmt.Fprintf(stderr, "cannot read bundle: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if err := agent.Uninstall(ctx, paths, agent.UninstallOptions{KeepScanner: *keep, Engine: o}, log); err != nil {
		fmt.Fprintf(stderr, "uninstall failed: %v\n  setup output: %s\n", err, paths.ScannerSetupLog())
		return 1
	}
	agent.RemoveProgram(ctx, paths, log)
	fmt.Fprintln(stdout, "TowerHound agent uninstalled.")
	return 0
}

func cmdService(ctx context.Context, paths config.Paths, args []string, stdout, stderr io.Writer, log *slog.Logger) int {
	if len(args) != 1 || (args[0] != "install" && args[0] != "restart") {
		fmt.Fprintln(stderr, "usage: towerhound-agent service install|restart")
		return 2
	}
	if args[0] == "restart" {
		if err := service(paths, log).Restart(ctx); err != nil {
			fmt.Fprintf(stderr, "service restart failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "agent restarted")
		return 0
	}
	if config.UserMode() {
		changed, err := agent.InstallUserService(ctx, paths, log)
		if err != nil {
			fmt.Fprintf(stderr, "service install failed: %v\n", err)
			return 1
		}
		state := "unchanged"
		if changed {
			state = "written"
		}
		fmt.Fprintf(stdout, "crontab entry (supervise every minute): %s\n", state)
		return 0
	}
	changed, err := agent.InstallService(log)
	if err != nil {
		fmt.Fprintf(stderr, "service install failed: %v\n", err)
		return 1
	}
	state := "unchanged"
	if changed {
		state = "written"
	}
	fmt.Fprintf(stdout, "systemd unit %s: %s\n", agent.SystemdUnitFile, state)
	return 0
}

func cmdUpdate(ctx context.Context, paths config.Paths, args []string, stderr io.Writer, log *slog.Logger) int {
	const use = "usage: towerhound-agent update guard --version V [--bin PATH]"
	if len(args) == 0 || args[0] != "guard" {
		fmt.Fprintln(stderr, use)
		return 2
	}
	fs := flag.NewFlagSet("update guard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ver := fs.String("version", "", "version that must have confirmed itself")
	bin := fs.String("bin", update.InstalledBinPath(), "installed binary")
	if err := fs.Parse(args[1:]); err != nil || *ver == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, use)
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := update.Guard(ctx, paths.StateDir, *bin, *ver, service(paths, log), log, time.Now()); err != nil {
		log.Error("update guard failed", "err", err)
		return 1
	}
	return 0
}
