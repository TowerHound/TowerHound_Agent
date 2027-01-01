package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/engine"
	"github.com/TowerHound/TowerHound_Agent/internal/hostinfo"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/metrics"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/spool"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
	"github.com/TowerHound/TowerHound_Agent/internal/supervise"
	"github.com/TowerHound/TowerHound_Agent/internal/update"
	"github.com/TowerHound/TowerHound_Agent/internal/version"
)

var tokenPattern = regexp.MustCompile(`^th_enr_[0-9A-Za-z]{32}$`)

// NewClient builds a client from the config and key.
func NewClient(cfg *config.Agent, key *identity.Key, rootCAs *x509.CertPool, log *slog.Logger) (*api.Client, error) {
	return api.New(api.Options{BaseURL: cfg.APIURL, Signer: key, AgentID: cfg.AgentID, Proxy: cfg.Proxy, RootCAs: rootCAs, Logger: log})
}

// EnrollOptions holds the `enroll` flags.
type EnrollOptions struct {
	Token     string
	APIURL    string // if empty, agent.toml / default
	Proxy     string
	Reinstall bool
	RootCAs   *x509.CertPool // tests
}

// EnrollError is a human-readable error shown to the user (exit code 1).
type EnrollError struct{ Msg string }

func (e *EnrollError) Error() string { return e.Msg }

// Enroll implements protocol §5.1: generates the key pair, writes it to disk, enrolls and writes agent.toml.
func Enroll(ctx context.Context, paths config.Paths, opts EnrollOptions, probe hostinfo.Probe, engine scanner.Engine, log *slog.Logger) (*api.EnrollResponse, *config.Agent, error) {
	if !tokenPattern.MatchString(opts.Token) {
		return nil, nil, &EnrollError{"invalid enrollment token format (th_enr_ + 32 characters); get a new token from the panel"}
	}
	cfg, err := config.LoadAgent(paths.AgentFile())
	if err != nil {
		return nil, nil, err
	}
	if cfg.Enrolled() && !opts.Reinstall {
		return nil, nil, &EnrollError{fmt.Sprintf("this server is already enrolled (agent_id %s); use --reinstall to replace the existing enrollment", cfg.AgentID)}
	}
	if opts.APIURL != "" {
		cfg.APIURL = opts.APIURL
	}
	if opts.Proxy != "" {
		cfg.Proxy = opts.Proxy
	}
	if err := paths.EnsureDirs(); err != nil {
		return nil, nil, err
	}
	// The new key is written to disk before the request (protocol §5.1) but replaces the existing agent.key only
	// after enrollment succeeds: a failed --reinstall must not break the working identity.
	key, err := identity.Generate()
	if err != nil {
		return nil, nil, err
	}
	newKey := paths.KeyFile() + ".new"
	if err := key.Save(newKey); err != nil {
		return nil, nil, fmt.Errorf("failed to write %s: %w", newKey, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(newKey)
		}
	}()
	enrollCfg := *cfg
	enrollCfg.AgentID = "" // enroll is signed without agent_id
	client, err := NewClient(&enrollCfg, key, opts.RootCAs, log)
	if err != nil {
		return nil, nil, err
	}
	if engine.Dir == "" {
		engine.Dir = cfg.ScannerDir
	}
	if engine.BinPath == "" {
		engine.BinPath = cfg.ScannerBin
	}
	if probe.MachineIDFile == "" {
		probe.MachineIDFile = paths.MachineIDFile()
	}
	req := api.EnrollRequest{
		Token: opts.Token, PublicKey: key.PublicKeyBase64(), ReplaceExisting: opts.Reinstall,
		Agent:   api.AgentInfo{Version: version.Version, Channel: cfg.Channel, AutoUpdate: cfg.AutoUpdate},
		Host:    probe.Host(),
		Scanner: ScannerInfo(ctx, engine, engine, paths, nil),
	}
	resp, err := client.Enroll(ctx, req)
	if err != nil {
		return nil, nil, enrollError(err)
	}
	if resp.KeyFingerprint != key.Fingerprint() {
		return nil, nil, fmt.Errorf("key fingerprint reported by the API (%s) does not match the local key (%s)", resp.KeyFingerprint, key.Fingerprint())
	}
	if err := os.Rename(newKey, paths.KeyFile()); err != nil {
		return nil, nil, fmt.Errorf("failed to move key into place: %w", err)
	}
	committed = true
	cfg.AgentID = resp.AgentID
	cfg.EnrolledAt = time.Now().Unix()
	cfg.ServerName = resp.Server.Name
	cfg.OrganizationName = resp.Server.Organization.Name
	if err := cfg.Save(paths.AgentFile()); err != nil {
		return nil, nil, err
	}
	_ = os.Remove(paths.RevokedFile())
	return resp, cfg, nil
}

func enrollError(err error) error {
	e, ok := api.AsError(err)
	if !ok {
		return fmt.Errorf("API unreachable: %w", err)
	}
	switch e.Code {
	case api.CodeTokenInvalid:
		return &EnrollError{"invalid enrollment token; get a new token from the panel"}
	case api.CodeTokenExpired:
		return &EnrollError{"enrollment token has expired (1 hour); get a new token from the panel"}
	case api.CodeTokenUsed:
		return &EnrollError{"enrollment token has already been used; get a new token from the panel"}
	case api.CodeServerQuotaExceeded:
		return &EnrollError{"server quota reached; increase the server count in the panel"}
	case api.CodeOrganizationSuspended:
		return &EnrollError{"organization is suspended; check the billing status in the panel"}
	case api.CodeAlreadyEnrolled:
		name := ""
		if e.ExistingServer != nil {
			name = e.ExistingServer.Name
		}
		return &EnrollError{fmt.Sprintf("this machine is already enrolled in the panel (%q); use --reinstall to replace the existing enrollment", name)}
	case api.CodeValidationFailed:
		return &EnrollError{fmt.Sprintf("API rejected the enrollment request: %s %v", e.Message, e.Fields)}
	}
	return err
}

// StatusInfo is the `status` output (does not contact the API).
type StatusInfo struct {
	Version          string         `json:"version"`
	DevBuild         bool           `json:"dev_build"`
	UserMode         bool           `json:"user_mode"` // running without root (crontab supervisor, own home only)
	Enrolled         bool           `json:"enrolled"`
	AgentID          string         `json:"agent_id,omitempty"`
	APIURL           string         `json:"api_url"`
	ServerName       string         `json:"server_name,omitempty"`
	Organization     string         `json:"organization,omitempty"`
	KeyFingerprint   string         `json:"key_fingerprint,omitempty"`
	KeyError         string         `json:"key_error,omitempty"`
	Revoked          string         `json:"revoked,omitempty"`
	Policy           api.PolicyInfo `json:"policy"`
	LocalPolicy      bool           `json:"local_policy"`
	ScannerAvailable bool           `json:"scanner_available"`
	ScannerVersion   string         `json:"scanner_version,omitempty"`
	LastHeartbeatAt  int64          `json:"last_heartbeat_at,omitempty"`
	LastHeartbeatErr string         `json:"last_heartbeat_error,omitempty"`
	LastIngestAt     int64          `json:"last_ingest_at,omitempty"`
	ReportsSent      int            `json:"reports_sent"`
	Spool            api.SpoolInfo  `json:"spool"`
	// Server health metrics: the monitoring plan in use (empty = built-in defaults) and the batches awaiting delivery.
	MetricsPlanSHA256  string         `json:"metrics_plan_sha256,omitempty"`
	MetricsLocal       policy.Metrics `json:"metrics_policy"`
	MetricsPending     int            `json:"metrics_pending_batches"`
	MetricsPendingSize int64          `json:"metrics_pending_bytes"`
	// AttackScoring is off, observe or block (protocol §18).
	AttackScoring string `json:"attack_scoring"`
	// Realtime is the last state of real-time protection (protocol §22).
	Realtime string `json:"realtime"`
	// SiteBlocks is the setting of the addresses blocked in the sites of a hosting account (protocol §23).
	SiteBlocks string `json:"site_blocks"`
	// Self-update: an installed update waiting for its first heartbeat, and the last attempt.
	UpdatePending     *update.Pending    `json:"update_pending,omitempty"`
	UpdateLastAttempt *api.UpdateAttempt `json:"update_last_attempt,omitempty"`
}

// Status builds a status summary from local files.
func Status(paths config.Paths, devBuild bool) (*StatusInfo, error) {
	cfg, err := config.LoadAgent(paths.AgentFile())
	if err != nil {
		return nil, err
	}
	m := scanner.Engine{Dir: cfg.ScannerDir, BinPath: cfg.ScannerBin}
	si := &StatusInfo{Version: version.Version, DevBuild: devBuild, UserMode: config.UserMode(), Enrolled: cfg.Enrolled(), AgentID: cfg.AgentID, APIURL: cfg.APIURL,
		ServerName: cfg.ServerName, Organization: cfg.OrganizationName,
		ScannerAvailable: m.Available(), ScannerVersion: readScannerMeta(paths).Version}
	pol := policy.Load(paths.PolicyFile())
	si.Policy, si.LocalPolicy, si.MetricsLocal = pol.Info(), pol.Local(), pol.Metrics
	si.AttackScoring = ipsStatus(paths, cfg.AgentID, pol)
	si.Realtime = realtimeStatus(paths, cfg.AgentID, pol)
	si.SiteBlocks = siteBlocksStatus(paths, cfg.AgentID, pol)
	if k, err := identity.Load(paths.KeyFile()); err == nil {
		si.KeyFingerprint = k.Fingerprint()
	} else if !errors.Is(err, os.ErrNotExist) {
		si.KeyError = err.Error()
	}
	if b, err := os.ReadFile(paths.RevokedFile()); err == nil {
		si.Revoked = strings.TrimSpace(string(b))
	}
	if _, err := os.Stat(paths.StateFile()); err == nil {
		if st, err := state.Open(paths.StateFile()); err == nil {
			st.View(func(s state.State) {
				si.LastHeartbeatAt, si.LastHeartbeatErr, si.LastIngestAt, si.ReportsSent = s.LastHeartbeatAt, s.LastHeartbeatErr, s.LastIngestAt, len(s.ReportsSent)
			})
		}
	}
	si.Spool = (&spool.Spool{Dir: paths.SpoolDir()}).Stats()
	if p, err := metrics.LoadPlan(paths.MetricsPlanFile()); err == nil && p != nil {
		si.MetricsPlanSHA256 = p.SHA256
	}
	si.MetricsPending, si.MetricsPendingSize = (&metrics.Spool{Dir: paths.MetricsSpoolDir()}).Stats()
	us := update.ReadState(paths.StateDir)
	si.UpdatePending, si.UpdateLastAttempt = us.Pending, us.LastAttempt
	return si, nil
}

// UninstallOptions are the `uninstall` flags.
type UninstallOptions struct {
	RootCAs             *x509.CertPool // tests
	KeepScanner         bool           // keep the scanner engine even if the agent installed it
	Engine              engine.Options // bundle used to remove the engine
	QuarantineBackupDir string         // QuarantineBackupDir() if empty
}

// Uninstall sends deregister to the API (continues even if it fails), stops the service, takes the blocked addresses out
// of the sites, removes the scanner engine if the agent installed it (scannerInstalledByAgent; a non-empty quarantine is
// copied aside first) and removes the agent's own files. An engine that was already on the server is left in place. The
// unit file and the installed binary are removed by RemoveProgram (the `uninstall` command runs it afterwards).
func Uninstall(ctx context.Context, paths config.Paths, o UninstallOptions, log *slog.Logger) error {
	cfg, err := config.LoadAgent(paths.AgentFile())
	if err != nil {
		return err
	}
	purge := !o.KeepScanner && scannerInstalledByAgent(paths, o.Engine, log)
	if cfg.Enrolled() {
		if key, err := identity.Load(paths.KeyFile()); err != nil {
			log.Warn("failed to read key; skipping deregister", "err", err)
		} else if client, err := NewClient(cfg, key, o.RootCAs, log); err != nil {
			log.Warn("failed to build client; skipping deregister", "err", err)
		} else if err := client.Deregister(ctx, "uninstall", purge); api.IsCode(err, api.CodeAgentRevoked) {
			log.Info("server was already removed from the panel")
		} else if err != nil {
			log.Warn("deregister failed; the server will appear offline in the panel, remove it manually", "err", err)
		} else {
			log.Info("server removed from the panel (deregister)")
		}
	}
	stopService(ctx, paths, log)
	// Before the agent files go: afterwards nothing knows any more which files have blocked addresses in them.
	if err := SiteBlocker(paths, log).Clean(); err != nil {
		return fmt.Errorf("agent files kept; take the lines between the TowerHound marks out by hand and run uninstall again: %w", err)
	}
	if purge {
		// Before the agent files go: a failure leaves scanner.json in place so uninstall can be retried.
		if err := removeScanner(ctx, paths, o.Engine, o.QuarantineBackupDir, log); err != nil {
			return fmt.Errorf("scanner engine removal failed, agent files kept: %w", err)
		}
	}
	if !config.UserMode() {
		removeDropIn(log)
	}
	removePackages(ctx, paths, log)
	for _, p := range []string{paths.KeyFile(), paths.AgentFile(), paths.PolicyFile()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.RemoveAll(paths.StateDir); err != nil {
		return err
	}
	_ = os.Remove(paths.ConfigDir) // if empty
	if purge {
		log.Info("agent files and scanner engine removed", "config_dir", paths.ConfigDir, "state_dir", paths.StateDir)
	} else {
		log.Info("agent files removed; scanner engine left in place", "config_dir", paths.ConfigDir, "state_dir", paths.StateDir)
	}
	return nil
}

// stopService stops and disables the systemd unit if present, or in user mode removes the crontab entry and stops
// the running agent (best effort).
func stopService(ctx context.Context, paths config.Paths, log *slog.Logger) {
	if config.UserMode() {
		sup := UserSupervisor(paths, log)
		if removed, err := sup.RemoveCron(ctx, supervise.Crontab{}); err != nil {
			log.Warn("cannot remove the crontab entry", "err", err)
		} else if removed {
			log.Info("crontab entry removed")
		}
		if err := sup.Stop(ctx); err != nil {
			log.Warn("failed to stop the agent", "err", err)
		}
		return
	}
	const unit = "/etc/systemd/system/towerhound-agent.service"
	if _, err := os.Stat(unit); err != nil {
		return
	}
	for _, bin := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if _, err := os.Stat(bin); err != nil {
			continue
		}
		out, err := exec.Command(bin, "disable", "--now", "towerhound-agent.service").CombinedOutput()
		if err != nil {
			log.Warn("failed to stop service", "err", err, "output", strings.TrimSpace(string(out)))
		}
		return
	}
}
