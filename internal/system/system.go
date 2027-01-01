// Package system reads what the operating system has installed and what waits for it (protocol §25): packages with their
// origin and the version an update would bring, the running and the next kernel, PHP versions, services that still use
// replaced libraries and the state of the automatic updates of the distribution.
//
// It changes nothing. Package managers write caches, logs and locks even when they only answer a question, so they run in
// a process that cannot write to the disk and has no network (service.go). What needs the rights of root, the memory maps
// of the services, is read outside it (services.go).
package system

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Limits of one POST /system body (protocol §25.3).
const (
	MaxPackages = 10_000
	MaxRepos    = 200
	MaxPHP      = 50
	MaxSites    = 50 // per PHP version
	MaxServices = 64
)

// Package managers.
const (
	ManagerAPT = "apt"
	ManagerDNF = "dnf"
)

// Snapshot is what the server has and what waits for it.
type Snapshot struct {
	Manager  string    `json:"manager"`
	Packages []Package `json:"packages"`
	// Incomplete: a limit was reached or an entry has a form the API refuses, so packages are missing.
	Incomplete bool `json:"incomplete"`
	// Checked is false when the package manager could not say which updates there are: no list was ever downloaded, or one
	// of them is damaged. Packages without an update are not up to date then, they are unknown.
	Checked bool   `json:"checked"`
	Repos   []Repo `json:"repos"`

	Kernel  Kernel  `json:"kernel"`
	Restart Restart `json:"restart"`
	// Services run with a library or program that an update has replaced; null = not read.
	Services    []string     `json:"services"`
	PHP         []PHP        `json:"php"`
	AutoUpdates *AutoUpdates `json:"auto_updates"` // null = the distribution's tool is not installed
}

// Package is one installed package.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"` // with epoch and release, as the package manager compares it
	Arch    string `json:"arch"`
	// Source is the source package, which security records of Debian and Ubuntu name; SourceVersion only if it differs.
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	Module        string `json:"module,omitempty"` // module stream of an rpm, "php:8.2"
	Repo          string `json:"repo,omitempty"`   // name of the repository it came from, if known; never an address
	// Update is null when there is none, see Checked.
	Update *Update `json:"update,omitempty"`
	Hold   string  `json:"hold,omitempty"` // why the update is not installed: HoldManager or HoldPolicy
}

// Update is the version the package manager would install.
type Update struct {
	Version string `json:"version"`
	Repo    string `json:"repo,omitempty"`
}

// Reasons an update is held back.
const (
	HoldManager = "manager" // apt-mark hold, versionlock or an exclude line in the configuration of dnf
	HoldPolicy  = "policy"  // [system] exclude in policy.toml
)

// Repo is a configured repository.
type Repo struct {
	Name        string `json:"name"`
	RefreshedAt int64  `json:"refreshed_at,omitempty"` // when its list was last confirmed to be current; 0 = never
}

// Kinds of Kernel.Source.
const (
	KernelPackages  = "packages"  // the running kernel is an installed one
	KernelForeign   = "foreign"   // it is not: the provider starts a kernel of its own
	KernelContainer = "container" // the kernel belongs to the host
)

// Kernel is what runs and what would run after a restart.
type Kernel struct {
	Running string `json:"running"`
	Source  string `json:"source"`
	Next    string `json:"next,omitempty"` // a newer installed kernel, "" = none
	// LivePatch names the tool that changes the running kernel: "kernelcare" or "livepatch".
	LivePatch string `json:"live_patch,omitempty"`
}

// Restart holds the other signs of a pending restart.
type Restart struct {
	BootedAt  int64    `json:"booted_at"`
	Libraries []string `json:"libraries"` // packages every process uses, installed after the start
	Flag      bool     `json:"flag"`      // the distribution asks for a restart (/run/reboot-required)
}

// Where a PHP comes from.
const (
	PHPPlesk  = "plesk"
	PHPCPanel = "cpanel"
	PHPRemi   = "remi"
	PHPAlt    = "alt" // CloudLinux and TuxCare: the vendor patches versions php.net has given up
	PHPSystem = "system"
)

// PHP is one installed PHP version.
type PHP struct {
	Version string   `json:"version"` // "8.3.14"
	Source  string   `json:"source"`
	Repo    string   `json:"repo,omitempty"`
	Pools   int      `json:"pools"` // PHP-FPM pools that use it
	Sites   []string `json:"sites"` // names of them that are a site
}

// Pool is a PHP-FPM pool: the PHP it uses and its names.
type Pool struct {
	Source  string
	Version string // "8.3"
	Names   []string
}

// AutoUpdates is the state of the tool that installs updates on its own.
type AutoUpdates struct {
	Tool      string `json:"tool"` // "unattended-upgrades", "dnf-automatic" or "cpanel"
	Enabled   bool   `json:"enabled"`
	LastRunAt int64  `json:"last_run_at,omitempty"`
}

// The shapes the API accepts. Packages and versions go into pages and e-mails, so neither side takes anything else.
var (
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_+~^-]{0,127}$`)
	archRe    = regexp.MustCompile(`^[a-z0-9_-]{1,20}$`)
	moduleRe  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}:[A-Za-z0-9._+-]{1,64}$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:+~()-]{0,99}$`)
	siteRe    = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])$`)
	kernelRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}$`)
)

// customRepo stands for a repository whose name is not sent, see repoName.
const customRepo = "custom"

// repoName returns a name that is safe to send. Names that dnf makes out of an address can hold a host name or a
// password; those have a character that is not allowed here, or the caller knows them.
func repoName(s string) string {
	if s == "" {
		return ""
	}
	if !repoRe.MatchString(s) {
		return customRepo
	}
	return s
}

// keep drops what the API would refuse, and applies the limits.
func (s *Snapshot) keep() {
	s.Packages = slices.DeleteFunc(s.Packages, func(p Package) bool {
		bad := !nameRe.MatchString(p.Name) || !versionRe.MatchString(p.Version) || !archRe.MatchString(p.Arch) ||
			p.Update != nil && !versionRe.MatchString(p.Update.Version)
		s.Incomplete = s.Incomplete || bad
		return bad
	})
	for i := range s.Packages {
		p := &s.Packages[i]
		if !nameRe.MatchString(p.Source) {
			p.Source, p.SourceVersion = "", ""
		}
		if !versionRe.MatchString(p.SourceVersion) || p.SourceVersion == p.Version {
			p.SourceVersion = ""
		}
		if !moduleRe.MatchString(p.Module) {
			p.Module = ""
		}
	}
	slices.SortFunc(s.Packages, func(a, b Package) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Arch, b.Arch), compareVersions(a.Version, b.Version))
	})
	if len(s.Packages) > MaxPackages {
		s.Packages, s.Incomplete = s.Packages[:MaxPackages], true
	}
	if len(s.Repos) > MaxRepos {
		s.Repos, s.Incomplete = s.Repos[:MaxRepos], true
	}
}

// Hold marks the packages that [system] exclude in policy.toml names.
func (s *Snapshot) Hold(patterns []string) {
	for i := range s.Packages {
		p := &s.Packages[i]
		if slices.ContainsFunc(patterns, func(pattern string) bool { m, _ := path.Match(pattern, p.Name); return m }) {
			p.Hold = HoldPolicy
		}
	}
}

// Updates counts the packages with an update.
func (s *Snapshot) Updates() int {
	n := 0
	for _, p := range s.Packages {
		if p.Update != nil {
			n++
		}
	}
	return n
}

// addRepo notes a repository. Two with the same name count as the older one.
func addRepo(list []Repo, name string, at int64) []Repo {
	for i := range list {
		if list[i].Name == name {
			list[i].RefreshedAt = min(list[i].RefreshedAt, at)
			return list
		}
	}
	return append(list, Repo{Name: name, RefreshedAt: at})
}
