// Package config manages the agent's file paths and /etc/towerhound/agent.toml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Default paths and address (protocol §1, §5.1).
const (
	DefaultConfigDir = "/etc/towerhound"
	DefaultStateDir  = "/var/lib/towerhound"
	DefaultAPIURL    = "https://api.towerhound.com/agent/v1"
)

// UserMode reports whether the agent runs without root (typically shared hosting): its files live under
// ~/.towerhound, a crontab entry replaces the systemd unit and only the user's own home directory is scanned.
// A variable so tests can pin it.
var UserMode = func() bool { return os.Geteuid() != 0 }

// UserBaseName is the directory under the user's home that holds everything in user mode.
const UserBaseName = ".towerhound"

// HomeDir returns the current user's home directory ($HOME, else the passwd entry).
func HomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return filepath.Clean(h)
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return filepath.Clean(u.HomeDir)
	}
	return ""
}

// UserBaseDir is ~/.towerhound.
func UserBaseDir() string { return filepath.Join(HomeDir(), UserBaseName) }

// DefaultPaths are /etc/towerhound and /var/lib/towerhound, or ~/.towerhound/etc and ~/.towerhound/var in user mode.
func DefaultPaths() Paths {
	if UserMode() {
		base := UserBaseDir()
		return Paths{ConfigDir: filepath.Join(base, "etc"), StateDir: filepath.Join(base, "var")}
	}
	return Paths{ConfigDir: DefaultConfigDir, StateDir: DefaultStateDir}
}

// Paths are the files the agent touches. For development, override them with --config-dir/--state-dir or
// TOWERHOUND_CONFIG_DIR/TOWERHOUND_STATE_DIR.
type Paths struct {
	ConfigDir string
	StateDir  string
}

func (p Paths) KeyFile() string     { return filepath.Join(p.ConfigDir, "agent.key") }
func (p Paths) AgentFile() string   { return filepath.Join(p.ConfigDir, "agent.toml") }
func (p Paths) PolicyFile() string  { return filepath.Join(p.ConfigDir, "policy.toml") }
func (p Paths) StateFile() string   { return filepath.Join(p.StateDir, "state.json") }
func (p Paths) SpoolDir() string    { return filepath.Join(p.StateDir, "spool") }
func (p Paths) RevokedFile() string { return filepath.Join(p.StateDir, "revoked") }
func (p Paths) MachineIDFile() string {
	return filepath.Join(p.StateDir, "machine-id")
}
func (p Paths) ScannerMetaFile() string { return filepath.Join(p.StateDir, "scanner.json") }

// MetricsPlanFile is the monitoring plan received from the API (protocol §14.7).
func (p Paths) MetricsPlanFile() string { return filepath.Join(p.StateDir, "metrics-plan.json") }

// TrafficStateFile stores where each access log was read up to (protocol §16.5).
func (p Paths) TrafficStateFile() string { return filepath.Join(p.StateDir, "access-logs.json") }

// SSHStateFile stores where the SSH login records were read up to (protocol §20.3).
func (p Paths) SSHStateFile() string { return filepath.Join(p.StateDir, "ssh-logins.json") }

// IPSPolicyFile is the last ips_policy received from the panel (protocol §18).
func (p Paths) IPSPolicyFile() string { return filepath.Join(p.StateDir, "ips-policy.json") }

// IPSStateFile holds the decisions of the address scoring and the earlier offences (protocol §18).
func (p Paths) IPSStateFile() string { return filepath.Join(p.StateDir, "ips-state.json") }

// IPListPolicyFile is the last ip_list received from the panel (protocol §21).
func (p Paths) IPListPolicyFile() string { return filepath.Join(p.StateDir, "ip-list-policy.json") }

// IPListFile is the signed list of known bad addresses (protocol §21).
func (p Paths) IPListFile() string { return filepath.Join(p.StateDir, "ip-list.json") }

// SiteBlocksPolicyFile is the last site_blocks received from the panel (protocol §23).
func (p Paths) SiteBlocksPolicyFile() string {
	return filepath.Join(p.StateDir, "site-blocks-policy.json")
}

// SiteBlocksFile lists the .htaccess files with blocked addresses (protocol §23).
func (p Paths) SiteBlocksFile() string { return filepath.Join(p.StateDir, "site-blocks.json") }

// RealtimeFile holds the real-time protection setting and its last state.
func (p Paths) RealtimeFile() string { return filepath.Join(p.StateDir, "realtime.json") }

// RealtimeDir holds the file lists and the working directories of real-time protection.
func (p Paths) RealtimeDir() string { return filepath.Join(p.StateDir, "realtime") }

// AppsStateDir holds the checksums of the PHP files of each project (protocol §19.5).
func (p Paths) AppsStateDir() string { return filepath.Join(p.StateDir, "apps") }

// PackagesDir holds the previews of package updates and the output of Composer (protocol §24).
func (p Paths) PackagesDir() string { return filepath.Join(p.StateDir, "packages") }

// ComposerFile holds the signed records of Composer versions.
func (p Paths) ComposerFile() string { return filepath.Join(p.StateDir, "packages", "composer.json") }

// ComposerDir holds the Composer program. It is outside StateDir, which only root can enter: the owners of the sites run it.
func (p Paths) ComposerDir() string { return p.StateDir + "-composer" }

// MetricsSpoolDir holds metric batches awaiting delivery (protocol §14.3).
func (p Paths) MetricsSpoolDir() string { return filepath.Join(p.SpoolDir(), "metrics") }

// ScannerSetupLog receives the raw output of the scanner engine setup (overwritten on each run).
func (p Paths) ScannerSetupLog() string { return filepath.Join(p.StateDir, "scanner-setup.log") }

// EnsureDirs creates the directories with root-only permissions.
func (p Paths) EnsureDirs() error {
	for _, d := range []string{p.ConfigDir, p.StateDir, p.SpoolDir(), filepath.Join(p.SpoolDir(), "rejected"), p.MetricsSpoolDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Agent is the content of agent.toml. agent_id is written at enrollment; api_url/proxy/scanner_dir/scanner_bin may be edited by hand.
type Agent struct {
	APIURL     string `toml:"api_url"`
	AgentID    string `toml:"agent_id"`
	Proxy      string `toml:"proxy,omitempty"`
	Channel    string `toml:"channel"`
	AutoUpdate bool   `toml:"auto_update"`
	ScannerDir string `toml:"scanner_dir,omitempty"`
	ScannerBin string `toml:"scanner_bin,omitempty"`
	// Informational (status output).
	EnrolledAt       int64  `toml:"enrolled_at,omitempty"`
	ServerName       string `toml:"server_name,omitempty"`
	OrganizationName string `toml:"organization_name,omitempty"`
}

// ErrNotEnrolled means agent.toml is missing or agent_id is empty.
var ErrNotEnrolled = errors.New("agent is not enrolled: run `towerhound-agent enroll --token …` first")

// Defaults fills in empty fields.
func (a *Agent) Defaults() {
	if a.APIURL == "" {
		a.APIURL = DefaultAPIURL
	}
	if a.Channel == "" {
		a.Channel = "stable"
	}
}

// LoadAgent reads agent.toml; if the file does not exist it returns an empty struct with defaults.
func LoadAgent(path string) (*Agent, error) {
	a := &Agent{AutoUpdate: true}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		a.Defaults()
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	md, err := toml.NewDecoder(bytes.NewReader(b)).Decode(a)
	if err != nil {
		return nil, fmt.Errorf("cannot parse %s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		return nil, fmt.Errorf("%s: unknown key %s", path, und[0])
	}
	if a.Channel != "" && a.Channel != "stable" && a.Channel != "beta" {
		return nil, fmt.Errorf("%s: invalid channel %q (stable|beta)", path, a.Channel)
	}
	a.Defaults()
	return a, nil
}

// Save writes the file atomically with mode 0600.
func (a *Agent) Save(path string) error {
	var buf bytes.Buffer
	buf.WriteString("# TowerHound agent configuration. agent_id is written by enroll; do not edit it by hand.\n")
	if err := toml.NewEncoder(&buf).Encode(a); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, buf.Bytes(), 0o600)
}

// Enrolled reports whether agent_id is set.
func (a *Agent) Enrolled() bool { return strings.TrimSpace(a.AgentID) != "" }
