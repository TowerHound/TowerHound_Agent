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
	"os"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
)

// Actions: these six are the only ones the agent knows (agent protocol §6.4). There is no generic "run command"
// capability.
const (
	ScanAll    = "scan_all"
	ScanRecent = "scan_recent"
	Kill       = "kill"
	Quarantine = "quarantine"
	Clean      = "clean"
	Restore    = "restore"
)

// Actions is the allow list, in agent protocol order.
var Actions = []string{ScanAll, ScanRecent, Kill, Quarantine, Clean, Restore}

// Destructive lists the actions that modify files; they are disabled in monitor mode.
var Destructive = map[string]bool{Quarantine: true, Clean: true, Restore: true}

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

# Effective permissions = allow ∩ actions permitted by the mode.
allow = ["scan_all", "scan_recent", "kill", "quarantine", "clean", "restore"]

# Scan roots outside /home*/<user>/ and /var/www/vhosts/<domain>/; absolute and ending with "/".
extra_scan_roots = []
`

// Policy is the evaluated policy.
type Policy struct {
	Mode           string
	Allow          []string // effective permissions, in agent protocol order
	ExtraScanRoots []string
	SHA256         *string // nil if there is no file
	Err            string  // read/parse error; Mode is then monitor (fail safe)
}

type file struct {
	Mode           string    `toml:"mode"`
	Allow          *[]string `toml:"allow"`
	ExtraScanRoots []string  `toml:"extra_scan_roots"`
}

// Load reads the file and never returns an error. Without a file there is no local restriction (managed, all six
// actions, SHA256 nil). If the file exists but cannot be read or is invalid, the customer wanted a restriction:
// the agent fails safe (monitor) and reports the error in the heartbeat.
func Load(path string) Policy {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Policy{Mode: ModeManaged, Allow: effective(ModeManaged, Actions), ExtraScanRoots: []string{}}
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

func fallback(sha *string, msg string) Policy {
	return Policy{Mode: ModeMonitor, Allow: effective(ModeMonitor, Actions), ExtraScanRoots: []string{}, SHA256: sha, Err: msg}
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
	return Policy{Mode: mode, Allow: effective(mode, allow), ExtraScanRoots: roots}, nil
}

func effective(mode string, allow []string) []string {
	out := []string{}
	for _, a := range Actions {
		if !slices.Contains(allow, a) {
			continue
		}
		if mode == ModeMonitor && Destructive[a] {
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

// Permits reports whether the local policy allows the action.
func (p Policy) Permits(action string) bool { return slices.Contains(p.Allow, action) }

// Info returns the heartbeat policy block.
func (p Policy) Info() api.PolicyInfo {
	return api.PolicyInfo{Mode: p.Mode, Allow: p.Allow, ExtraScanRoots: p.ExtraScanRoots, SHA256: p.SHA256, Error: p.Err}
}
