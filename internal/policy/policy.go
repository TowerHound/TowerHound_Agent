// Package policy reads the optional local restriction on the customer's own server (/etc/towerhound/policy.toml)
// (agent protocol §6.5). Command mode (monitor + scan / managed) is a per-server setting in the panel and is
// enforced on the API side; this file can only narrow it: even if the panel allows an action, the server's root
// user can disable it here. The API cannot modify this file.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/packages"
)

// Actions: these are the only ones the agent knows (agent protocol §6.4, §17.4). There is no generic "run command"
// capability.
const (
	ScanAll    = "scan_all"
	ScanRecent = "scan_recent"
	Kill       = "kill"
	Quarantine = "quarantine"
	Clean      = "clean"
	Restore    = "restore"
	// FirewallApply loads port access rules (§17). FirewallConfirm and FirewallRollback finish its confirmation
	// window; they are not listed in policy.toml: they are permitted exactly when FirewallApply is.
	FirewallApply    = "firewall_apply"
	FirewallConfirm  = "firewall_confirm"
	FirewallRollback = "firewall_rollback"
	// IPSPolicy sets how attacking addresses are scored (§18). It changes nothing on the server, so it is not listed
	// in the allow list; [ips] enabled = false switches the scoring off whatever the panel sent.
	IPSPolicy = "ips_policy"
	// IPList switches the list of known bad addresses on or off (§21). It is not listed in the allow list either:
	// switching it on needs the permission for FirewallApply, switching it off nothing.
	IPList = "ip_list"
	// SiteBlocks sets the addresses blocked in the .htaccess files of an account without root (§23). It is not listed in
	// the allow list either and follows the same rule as IPList.
	SiteBlocks = "site_blocks"
	// PackagesPlan works out what an update of a project's packages would change (§24). It changes no file of the project,
	// but it starts a process as the owner of the project.
	PackagesPlan = "packages_plan"
	// PackagesApply makes the changes of a preview, PackagesRollback puts the earlier packages back.
	PackagesApply    = "packages_apply"
	PackagesRollback = "packages_rollback"
)

// Actions is the allow list of policy.toml, in agent protocol order.
var Actions = []string{ScanAll, ScanRecent, Kill, Quarantine, Clean, Restore, FirewallApply, PackagesPlan, PackagesApply, PackagesRollback}

// Commands is every action the agent accepts.
var Commands = []string{ScanAll, ScanRecent, Kill, Quarantine, Clean, Restore, FirewallApply, FirewallConfirm, FirewallRollback, IPSPolicy, IPList, SiteBlocks, PackagesPlan, PackagesApply, PackagesRollback}

// Destructive lists the actions that modify the server (files, packages or firewall); they are disabled in monitor mode.
var Destructive = map[string]bool{Quarantine: true, Clean: true, Restore: true, FirewallApply: true, PackagesApply: true, PackagesRollback: true}

// managedOnly lists the other actions that are disabled in monitor mode.
var managedOnly = map[string]bool{PackagesPlan: true}

// IsFirewall reports whether the action belongs to the port access rules.
func IsFirewall(action string) bool {
	return action == FirewallApply || action == FirewallConfirm || action == FirewallRollback
}

// IsPackages reports whether the action belongs to the package updates.
func IsPackages(action string) bool {
	return action == PackagesPlan || action == PackagesApply || action == PackagesRollback
}

// Modes.
const (
	ModeManaged = "managed"
	ModeMonitor = "monitor"
)

// ExampleFile is a sample local restriction file (README and tests). The agent never writes this file itself.
const ExampleFile = `# TowerHound local restriction file (optional). Only this server's root user can change it;
# the TowerHound panel and API cannot. Command mode is chosen in the panel; this file can only narrow it.
#
# mode = "monitor": monitor + scan only (scan_all, scan_recent, kill), whatever the panel says.
# mode = "managed": no additional local restriction (the panel setting applies).
mode = "monitor"

# Effective permissions = allow ∩ actions permitted by the mode. firewall_apply loads the port access rules chosen
# in the panel and lets the agent block attacking and known bad addresses (only in managed mode). packages_plan previews
# package updates, packages_apply makes them and packages_rollback takes them back, see [packages] (only in managed mode).
allow = ["scan_all", "scan_recent", "kill", "quarantine", "clean", "restore", "firewall_apply", "packages_plan", "packages_apply", "packages_rollback"]

# Scan roots outside /home*/<user>/ and /var/www/vhosts/<domain>/; absolute and ending with "/".
extra_scan_roots = []

# Server health metrics. The panel's watch list chooses what is sampled; these switches can only turn things off.
[metrics]
enabled = true          # false: no health metrics are collected or sent
services = true         # false: no service states are read
ports = true            # false: no open ports or connection counts are read
exclude_services = []   # unit names or glob patterns never read, e.g. ["custom-app.service", "php*-fpm.service"]

# Site traffic from the web server access logs (needs [metrics] enabled). The panel switches it on per server;
# these switches can only turn things off.
[traffic]
enabled = true          # false: access logs are not read
sources = true          # false: no visitor addresses are sent (busiest addresses, attackers)
exclude_sites = []      # site names or glob patterns never read, e.g. ["staging.example.com", "*.test"]
trusted_proxies = []    # your own reverse proxies or load balancers, e.g. ["10.0.0.0/8"]; their X-Forwarded-For is used
                        # and they are never blocked as a known bad address

# Failed SSH logins: how often and from which addresses, read from the journal or the authentication log. User names are
# never sent and nothing is blocked. It needs [metrics] enabled. false: the logins are not read, whatever the panel says.
[ssh]
enabled = true

# Port access rules (IP / country) and blocked addresses (attacking and known bad ones). false: the agent removes its
# nftables tables (inet towerhound, inet towerhound_auto, inet towerhound_list), loads no rules and blocks nobody, whatever
# the panel says. "towerhound-agent firewall off" does the same until "towerhound-agent firewall on".
# Without root (hosting account) this is the switch for the addresses blocked in the .htaccess files of the sites: false
# takes them out again.
[firewall]
enabled = true

# Attack scoring: which visitor addresses attack this server, judged from the access logs. The panel switches it on and
# chooses whether they are only listed or blocked on ports 80 and 443 for a while. It needs [traffic] enabled and sources;
# blocking also needs [firewall] enabled and firewall_apply. false: nothing is scored, whatever the panel says.
[ips]
enabled = true

# Real-time protection: files written or moved into the sites are scanned within about a minute. The panel switches it on;
# it also needs scan_recent above. false: no files are watched, whatever the panel says.
[realtime]
enabled = true

# Projects (Laravel, CodeIgniter, Composer, npm) and the versions of their packages, read from their lock files so the
# panel can show known vulnerabilities. Of the PHP projects the agent also checks some settings and watches the PHP files.
# Sent are the project's path and type, the package names and versions, the results of the checks and the names of
# changed files; never a value from .env or the content of a file.
[apps]
enabled = true          # false: no project files are read, nothing is sent
settings = true         # false: .env and other settings are not read, the web server is not asked for private files
files = true            # false: PHP files are not compared with the official release or with the last deployment
exclude_paths = []      # directories or glob patterns never entered, e.g. ["/home/bob/private", "/var/www/vhosts/*.test"]
exclude_packages = []   # package names or glob patterns never sent, e.g. ["acme/*", "@acme/*"]

# Package updates: which Composer packages of a project would move to which version, and the update itself. The panel
# switches it on per server. Composer never runs as root: it runs as the owner of the project, in a process that can write
# to the directory of the new packages only and cannot reach private networks or this server. At most 20 updates are made
# in 24 hours, 5 of them in one project; nothing can raise that. It needs managed mode, the three packages_ actions above
# and [apps] enabled; exclude_paths keeps a project out. Without packages_apply there are only previews. false: no such
# command is carried out, whatever the panel says.
[packages]
enabled = true
allow_hosts = []        # addresses or networks of your own Composer repositories, e.g. ["10.0.0.5"]

# System packages: what the distribution's package manager has installed, which updates it knows and whether a restart
# waits. The agent only reads: it downloads no lists, installs nothing and restarts nothing. Sent are package names,
# versions and the names of repositories, never their addresses.
[system]
enabled = true          # false: no system packages are read or sent, and what the panel has is deleted
exclude = []            # packages you never want updated, names or glob patterns, e.g. ["mariadb-server*", "docker-ce"]
`

// Policy is the evaluated policy.
type Policy struct {
	Mode           string
	Allow          []string // effective permissions, in agent protocol order
	ExtraScanRoots []string
	Metrics        Metrics
	// FirewallEnabled is false when policy.toml switches the port access rules and blocked addresses off.
	FirewallEnabled bool
	// IPSEnabled is false when policy.toml switches the attack scoring off.
	IPSEnabled bool
	// RealtimeEnabled is false when policy.toml switches real-time protection off.
	RealtimeEnabled bool
	Apps            Apps
	// PackagesEnabled is false when policy.toml switches package updates off. PackagesHosts are the private addresses
	// Composer may reach.
	PackagesEnabled bool
	PackagesHosts   []netip.Prefix
	System          System
	SHA256          *string // nil if there is no file
	Err             string  // read/parse error; Mode is then monitor and metrics are off (fail safe)
}

// System is the local restriction on the inventory of the operating system.
type System struct {
	Enabled bool     // false: no system packages are read
	Exclude []string // names or path.Match patterns of packages that are never updated
}

// Equal reports whether both restrict the same.
func (s System) Equal(b System) bool {
	return s.Enabled == b.Enabled && slices.Equal(s.Exclude, b.Exclude)
}

// Apps is the local restriction on the project and package inventory.
type Apps struct {
	Enabled         bool     // false: no project files are read
	Settings        bool     // false: no settings are read and the web server is not asked for private files
	Files           bool     // false: PHP files are not watched
	ExcludePaths    []string // absolute paths or path.Match patterns; never entered
	ExcludePackages []string // package names or path.Match patterns; never sent
}

// Equal reports whether both restrict the same.
func (a Apps) Equal(b Apps) bool {
	return a.Enabled == b.Enabled && a.Settings == b.Settings && a.Files == b.Files && slices.Equal(a.ExcludePaths, b.ExcludePaths) && slices.Equal(a.ExcludePackages, b.ExcludePackages)
}

// Metrics is the local restriction on server health metrics. The monitoring plan from the API decides what is
// sampled and how often; this can only switch collection off.
type Metrics struct {
	Enabled         bool     `json:"enabled"`          // false: nothing is sampled or sent
	Services        bool     `json:"services"`         // false: no service states are read (the inventory lists no units)
	ExcludeServices []string `json:"exclude_services"` // path.Match patterns on full unit names; never read
	Ports           bool     `json:"ports"`            // false: no open ports or connection counts are read
	// [traffic]
	Traffic        bool     `json:"traffic"`         // false: access logs are not read
	TrafficSources bool     `json:"traffic_sources"` // false: no visitor addresses are sent
	ExcludeSites   []string `json:"exclude_sites"`   // path.Match patterns on site names; never read
	TrustedProxies []string `json:"trusted_proxies"` // addresses or prefixes whose X-Forwarded-For is believed
	// [ssh]
	SSH bool `json:"ssh"` // false: failed SSH logins are not read
}

// Bounds of the list settings.
const (
	MaxExcludeServices = 64
	MaxExcludeSites    = 256
	MaxTrustedProxies  = 64
	MaxExcludeApps     = 256 // per list of [apps]
	MaxAllowHosts      = 64
	MaxExcludeSystem   = 256
)

// noMetricsRestriction is the metrics block without a local restriction.
func noMetricsRestriction() Metrics {
	return Metrics{Enabled: true, Services: true, ExcludeServices: []string{}, Ports: true,
		Traffic: true, TrafficSources: true, ExcludeSites: []string{}, TrustedProxies: []string{}, SSH: true}
}

type file struct {
	Mode           string       `toml:"mode"`
	Allow          *[]string    `toml:"allow"`
	ExtraScanRoots []string     `toml:"extra_scan_roots"`
	Metrics        *metricsFile `toml:"metrics"`
	Firewall       *struct {
		Enabled *bool `toml:"enabled"`
	} `toml:"firewall"`
	IPS *struct {
		Enabled *bool `toml:"enabled"`
	} `toml:"ips"`
	SSH *struct {
		Enabled *bool `toml:"enabled"`
	} `toml:"ssh"`
	Realtime *struct {
		Enabled *bool `toml:"enabled"`
	} `toml:"realtime"`
	Traffic *trafficFile `toml:"traffic"`
	Apps    *appsFile    `toml:"apps"`

	Packages *struct {
		Enabled    *bool    `toml:"enabled"`
		AllowHosts []string `toml:"allow_hosts"`
	} `toml:"packages"`
	System *struct {
		Enabled *bool    `toml:"enabled"`
		Exclude []string `toml:"exclude"`
	} `toml:"system"`
}

type appsFile struct {
	Enabled         *bool    `toml:"enabled"`
	Settings        *bool    `toml:"settings"`
	Files           *bool    `toml:"files"`
	ExcludePaths    []string `toml:"exclude_paths"`
	ExcludePackages []string `toml:"exclude_packages"`
}

type trafficFile struct {
	Enabled        *bool    `toml:"enabled"`
	Sources        *bool    `toml:"sources"`
	ExcludeSites   []string `toml:"exclude_sites"`
	TrustedProxies []string `toml:"trusted_proxies"`
}

type metricsFile struct {
	Enabled         *bool    `toml:"enabled"`
	Services        *bool    `toml:"services"`
	Ports           *bool    `toml:"ports"`
	ExcludeServices []string `toml:"exclude_services"`
}

// Load reads the file and never returns an error. Without a file there is no local restriction (managed, every
// action, SHA256 nil). If the file exists but cannot be read or is invalid, the customer wanted a restriction:
// the agent fails safe (monitor) and reports the error in the heartbeat.
func Load(path string) Policy {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Policy{Mode: ModeManaged, Allow: effective(ModeManaged, Actions), ExtraScanRoots: []string{}, Metrics: noMetricsRestriction(),
			FirewallEnabled: true, IPSEnabled: true, RealtimeEnabled: true, Apps: Apps{Enabled: true, Settings: true, Files: true}, PackagesEnabled: true, System: System{Enabled: true}}
	}
	if err != nil {
		return fallback(nil, "policy.toml could not be read: "+err.Error())
	}
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])
	p, err := Parse(b)
	if err != nil {
		return fallback(&h, err.Error())
	}
	p.SHA256 = &h
	return p
}

// Local reports whether a restriction comes from a local file (for status output).
func (p Policy) Local() bool { return p.SHA256 != nil || p.Err != "" }

// fallback is the most restrictive policy: monitor mode and no health metrics, since the file may have been meant
// to switch them off.
func fallback(sha *string, msg string) Policy {
	return Policy{
		Mode: ModeMonitor, Allow: effective(ModeMonitor, Actions), ExtraScanRoots: []string{},
		Metrics: Metrics{ExcludeServices: []string{}, ExcludeSites: []string{}, TrustedProxies: []string{}}, SHA256: sha, Err: msg,
	}
}

// Parse validates the content strictly: an unknown key, an unknown action or an invalid root is an error.
func Parse(b []byte) (Policy, error) {
	var f file
	md, err := toml.NewDecoder(bytes.NewReader(b)).Decode(&f)
	if err != nil {
		return Policy{}, fmt.Errorf("policy.toml could not be parsed: %w", err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		return Policy{}, fmt.Errorf("policy.toml unknown key: %s", und[0])
	}
	mode := f.Mode
	if mode == "" {
		mode = ModeManaged
	}
	if mode != ModeManaged && mode != ModeMonitor {
		return Policy{}, fmt.Errorf("policy.toml mode %q is invalid (managed|monitor)", f.Mode)
	}
	allow := Actions
	if f.Allow != nil {
		allow = *f.Allow
		for _, a := range allow {
			if !slices.Contains(Actions, a) {
				return Policy{}, fmt.Errorf("policy.toml allow: unknown action %q", a)
			}
		}
	}
	roots := []string{}
	for _, r := range f.ExtraScanRoots {
		if err := ValidateExtraRoot(r); err != nil {
			return Policy{}, err
		}
		roots = append(roots, r)
	}
	m, err := parseMetrics(f.Metrics)
	if err != nil {
		return Policy{}, err
	}
	if err := parseTraffic(f.Traffic, &m); err != nil {
		return Policy{}, err
	}
	inventory, err := parseApps(f.Apps)
	if err != nil {
		return Policy{}, err
	}
	m.SSH = f.SSH == nil || f.SSH.Enabled == nil || *f.SSH.Enabled
	fw := f.Firewall == nil || f.Firewall.Enabled == nil || *f.Firewall.Enabled
	ips := f.IPS == nil || f.IPS.Enabled == nil || *f.IPS.Enabled
	rt := f.Realtime == nil || f.Realtime.Enabled == nil || *f.Realtime.Enabled
	p := Policy{Mode: mode, Allow: effective(mode, allow), ExtraScanRoots: roots, Metrics: m, FirewallEnabled: fw, IPSEnabled: ips, RealtimeEnabled: rt, Apps: inventory, PackagesEnabled: true, System: System{Enabled: true}}
	if f.Packages != nil {
		p.PackagesEnabled = f.Packages.Enabled == nil || *f.Packages.Enabled
		if len(f.Packages.AllowHosts) > MaxAllowHosts {
			return Policy{}, fmt.Errorf("policy.toml packages.allow_hosts: at most %d entries", MaxAllowHosts)
		}
		if p.PackagesHosts, err = packages.ParseAllowHosts(f.Packages.AllowHosts); err != nil {
			return Policy{}, fmt.Errorf("policy.toml packages.allow_hosts %w", err)
		}
	}
	if f.System != nil {
		p.System.Enabled = f.System.Enabled == nil || *f.System.Enabled
		if len(f.System.Exclude) > MaxExcludeSystem {
			return Policy{}, fmt.Errorf("policy.toml system.exclude: at most %d entries", MaxExcludeSystem)
		}
		for _, pattern := range f.System.Exclude {
			if pattern = strings.TrimSpace(pattern); !apps.ValidPattern(pattern) || strings.ContainsAny(pattern, "/ ") {
				return Policy{}, fmt.Errorf("policy.toml system.exclude %q: not a package name or glob pattern", pattern)
			}
			p.System.Exclude = append(p.System.Exclude, pattern)
		}
	}
	return p, nil
}

func parseApps(f *appsFile) (Apps, error) {
	a := Apps{Enabled: true, Settings: true, Files: true}
	if f == nil {
		return a, nil
	}
	if f.Enabled != nil {
		a.Enabled = *f.Enabled
	}
	a.Settings = f.Settings == nil || *f.Settings
	a.Files = f.Files == nil || *f.Files
	if len(f.ExcludePaths) > MaxExcludeApps || len(f.ExcludePackages) > MaxExcludeApps {
		return Apps{}, fmt.Errorf("policy.toml apps: at most %d entries per list", MaxExcludeApps)
	}
	for _, p := range f.ExcludePaths {
		if !apps.ValidPattern(p) || !path.IsAbs(p) || path.Clean(p) == "/" {
			return Apps{}, fmt.Errorf("policy.toml apps.exclude_paths %q: not an absolute path or glob pattern", p)
		}
		a.ExcludePaths = append(a.ExcludePaths, path.Clean(p))
	}
	for _, p := range f.ExcludePackages {
		if p = strings.ToLower(strings.TrimSpace(p)); !apps.ValidPattern(p) {
			return Apps{}, fmt.Errorf("policy.toml apps.exclude_packages %q: not a package name or glob pattern", p)
		}
		a.ExcludePackages = append(a.ExcludePackages, p)
	}
	return a, nil
}

func parseMetrics(f *metricsFile) (Metrics, error) {
	m := noMetricsRestriction()
	if f == nil {
		return m, nil
	}
	if f.Enabled != nil {
		m.Enabled = *f.Enabled
	}
	if f.Services != nil {
		m.Services = *f.Services
	}
	if f.Ports != nil {
		m.Ports = *f.Ports
	}
	if len(f.ExcludeServices) > MaxExcludeServices {
		return Metrics{}, fmt.Errorf("policy.toml metrics.exclude_services: at most %d entries", MaxExcludeServices)
	}
	for _, p := range f.ExcludeServices {
		if err := ValidateServicePattern(p); err != nil {
			return Metrics{}, err
		}
		m.ExcludeServices = append(m.ExcludeServices, p)
	}
	return m, nil
}

func parseTraffic(f *trafficFile, m *Metrics) error {
	if f == nil {
		return nil
	}
	if f.Enabled != nil {
		m.Traffic = *f.Enabled
	}
	if f.Sources != nil {
		m.TrafficSources = *f.Sources
	}
	if len(f.ExcludeSites) > MaxExcludeSites {
		return fmt.Errorf("policy.toml traffic.exclude_sites: at most %d entries", MaxExcludeSites)
	}
	for _, p := range f.ExcludeSites {
		p = strings.ToLower(strings.TrimSpace(p))
		if _, err := path.Match(p, ""); err != nil || p == "" || strings.ContainsAny(p, "/ ") {
			return fmt.Errorf("policy.toml traffic.exclude_sites %q: not a site name or glob pattern", p)
		}
		m.ExcludeSites = append(m.ExcludeSites, p)
	}
	if len(f.TrustedProxies) > MaxTrustedProxies {
		return fmt.Errorf("policy.toml traffic.trusted_proxies: at most %d entries", MaxTrustedProxies)
	}
	for _, p := range f.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			if _, err := netip.ParseAddr(p); err != nil {
				return fmt.Errorf("policy.toml traffic.trusted_proxies %q: not an address or network", p)
			}
		}
		m.TrustedProxies = append(m.TrustedProxies, p)
	}
	return nil
}

// ValidateServicePattern checks an exclude_services entry: a unit name or a path.Match pattern.
func ValidateServicePattern(p string) error {
	bad := func(why string) error { return fmt.Errorf("policy.toml metrics.exclude_services %q: %s", p, why) }
	switch {
	case p == "" || len(p) > 255:
		return bad("must be 1-255 bytes")
	case strings.ContainsAny(p, "/ "):
		return bad("must be a unit name, without / or spaces")
	case strings.ContainsFunc(p, func(c rune) bool { return c < 0x20 || c == 0x7f }):
		return bad("must not contain control characters")
	}
	if _, err := path.Match(p, ""); err != nil {
		return bad("invalid pattern")
	}
	return nil
}

func effective(mode string, allow []string) []string {
	out := []string{}
	for _, a := range Actions {
		if !slices.Contains(allow, a) {
			continue
		}
		if mode == ModeMonitor && (Destructive[a] || managedOnly[a]) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// ValidateExtraRoot checks the format of an extra scan root.
func ValidateExtraRoot(r string) error {
	bad := func(why string) error { return fmt.Errorf("policy.toml extra_scan_roots %q: %s", r, why) }
	switch {
	case !strings.HasPrefix(r, "/") || !strings.HasSuffix(r, "/"):
		return bad("must be absolute and end with /")
	case r == "/" || r == "/home/" || r == "/var/www/vhosts/":
		return bad("cannot be a root covering the whole system or all users")
	case strings.Contains(r, "//") || strings.Contains(r, "/./") || strings.Contains(r, "/../"):
		return bad("must not contain //, /./ or /../")
	case strings.ContainsFunc(r, func(c rune) bool { return c < 0x20 || c == 0x7f }):
		return bad("must not contain control characters")
	}
	return nil
}

// Permits reports whether the local policy allows the action. Confirming and rolling back port access rules follow
// firewall_apply; rolling back is always permitted, since it only restores rules that were confirmed before.
func (p Policy) Permits(action string) bool {
	switch action {
	case FirewallRollback:
		return true
	case IPList, SiteBlocks:
		return true // command.Checker asks for FirewallApply when it switches them on
	case IPSPolicy:
		return true // the mode decides: command.Checker rejects anything but "off" while IPSEnabled is false
	case FirewallConfirm:
		action = FirewallApply
	}
	if action == FirewallApply && !p.FirewallEnabled {
		return false
	}
	// Package updates work on the projects of the inventory.
	if IsPackages(action) && !(p.PackagesEnabled && p.Apps.Enabled) {
		return false
	}
	return slices.Contains(p.Allow, action)
}

// Info returns the heartbeat policy block.
func (p Policy) Info() api.PolicyInfo {
	return api.PolicyInfo{Mode: p.Mode, Allow: p.Allow, ExtraScanRoots: p.ExtraScanRoots, SHA256: p.SHA256, Error: p.Err}
}
