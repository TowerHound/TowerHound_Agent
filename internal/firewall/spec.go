// Package firewall applies the port access rules chosen in the panel (agent protocol §17) and keeps the list of
// automatically blocked addresses (§18.7, auto.go).
//
// The agent owns two nftables tables and never touches anything else. The rules live in `inet towerhound`; its input chain
// runs before the iptables-nft filter chains (priority -5); since a packet has to be accepted by every base chain
// on the hook, these rules can only restrict further: a port closed by the host firewall (Plesk, ufw, firewalld)
// stays closed. The table is always replaced in one `nft -f` transaction.
//
// A rule set arrives as a signed firewall_apply command. Before it is loaded, a transient systemd timer is
// scheduled that restores the previous rule set unless the new one is confirmed in time: automatically after a
// successful heartbeat (the agent can still reach the API), and, for changes that can lock the owner out, by the
// user in the panel (firewall_confirm). The timer runs outside the agent's unit, so a crashed or killed agent
// cannot leave an unconfirmed rule set behind.
package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Limits of a rule set.
const (
	MaxScopes        = 64
	MaxRulesPerScope = 5000
	MaxRules         = 20000
	MaxPortItems     = 32
	MaxCountries     = 64
	// MaxAutoTimeout and MaxConfirmTimeout bound the confirmation windows.
	MaxAutoTimeout    = 600
	MaxConfirmTimeout = 3600
	MinTimeout        = 30
)

// Modes, actions, source types and confirmation kinds.
const (
	ModeAllowlist = "allowlist"
	ModeDenylist  = "denylist"

	ActionAllow = "allow"
	ActionDeny  = "deny"

	SourceIP      = "ip"
	SourceCIDR    = "cidr"
	SourceCountry = "country"

	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"
	ProtoBoth = "both"

	// ConfirmAuto: the rule set is kept after the first successful heartbeat.
	ConfirmAuto = "auto"
	// ConfirmUser: the user also has to confirm it in the panel before ConfirmTimeout.
	ConfirmUser = "user"
)

// Spec is the args object of firewall_apply.
type Spec struct {
	Revision int64  `json:"revision"`
	Confirm  string `json:"confirm"`
	// AutoTimeout: seconds for the first successful heartbeat after loading the rules.
	AutoTimeout int `json:"auto_timeout"`
	// ConfirmTimeout: seconds for the user's confirmation (ConfirmUser only).
	ConfirmTimeout int     `json:"confirm_timeout"`
	Geo            *Geo    `json:"geo"`
	Scopes         []Scope `json:"scopes"`
}

// Geo names the country data set and the digest of every country list the rules use. The lists themselves are
// downloaded separately (GET /agent/v1/firewall/geo/{version}/{cc}) and must match these digests.
type Geo struct {
	Version   string                `json:"version"`
	Countries map[string]GeoCountry `json:"countries"`
}

// GeoCountry is the digest of one country list.
type GeoCountry struct {
	SHA256 string `json:"sha256"`
	Ranges int    `json:"ranges"`
}

// Scope is a port × protocol scope with its mode and rules.
type Scope struct {
	ID       string `json:"id"`
	Ports    string `json:"ports"`
	Protocol string `json:"protocol"`
	Mode     string `json:"mode"`
	Rules    []Rule `json:"rules"`
}

// Rule is one source with an action.
type Rule struct {
	Action    string `json:"action"`
	Type      string `json:"type"`
	Source    string `json:"source"`
	ExpiresAt *int64 `json:"expires_at"`
}

// PortRange is an inclusive port range.
type PortRange struct{ From, To uint16 }

var (
	scopeIDPattern = regexp.MustCompile(`^[0-9A-Za-z_-]{1,40}$`)
	countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)
	geoVerPattern  = regexp.MustCompile(`^[0-9A-Za-z._-]{1,40}$`)
	shaPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseSpec decodes and validates firewall_apply args. Unknown fields are rejected (protocol §6.4).
func ParseSpec(raw []byte) (*Spec, error) {
	var s Spec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("args: extra data")
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Validate checks the rule set. The API has already refused conflicts; the agent checks again what it relies on.
func (s *Spec) Validate() error {
	if s.Revision < 1 {
		return errors.New("revision must be a positive integer")
	}
	switch s.Confirm {
	case ConfirmAuto, ConfirmUser:
	default:
		return fmt.Errorf("confirm must be %q or %q", ConfirmAuto, ConfirmUser)
	}
	if s.AutoTimeout < MinTimeout || s.AutoTimeout > MaxAutoTimeout {
		return fmt.Errorf("auto_timeout must be %d-%d seconds", MinTimeout, MaxAutoTimeout)
	}
	if s.Confirm == ConfirmUser && (s.ConfirmTimeout < s.AutoTimeout || s.ConfirmTimeout > MaxConfirmTimeout) {
		return fmt.Errorf("confirm_timeout must be between auto_timeout and %d seconds", MaxConfirmTimeout)
	}
	if len(s.Scopes) > MaxScopes {
		return fmt.Errorf("at most %d scopes", MaxScopes)
	}
	used := map[string]bool{}
	ids := map[string]bool{}
	total := 0
	var ranges [2][]PortRange // tcp, udp: specific scopes must not overlap
	all := [2]bool{}
	for i := range s.Scopes {
		sc := &s.Scopes[i]
		if !scopeIDPattern.MatchString(sc.ID) || ids[sc.ID] {
			return fmt.Errorf("scope %d: id must be unique and match %s", i, scopeIDPattern)
		}
		ids[sc.ID] = true
		if sc.Mode != ModeAllowlist && sc.Mode != ModeDenylist {
			return fmt.Errorf("scope %s: mode must be allowlist or denylist", sc.ID)
		}
		protos, err := protocols(sc.Protocol)
		if err != nil {
			return fmt.Errorf("scope %s: %w", sc.ID, err)
		}
		pr, err := ParsePorts(sc.Ports)
		if err != nil {
			return fmt.Errorf("scope %s: %w", sc.ID, err)
		}
		for _, p := range protos {
			if pr == nil {
				if all[p] {
					return fmt.Errorf("scope %s: more than one all-ports scope for %s", sc.ID, protoName(p))
				}
				all[p] = true
				continue
			}
			for _, r := range pr {
				for _, o := range ranges[p] {
					if r.From <= o.To && o.From <= r.To {
						return fmt.Errorf("scope %s: ports overlap another scope for %s", sc.ID, protoName(p))
					}
				}
			}
			ranges[p] = append(ranges[p], pr...)
		}
		if len(sc.Rules) > MaxRulesPerScope {
			return fmt.Errorf("scope %s: at most %d rules", sc.ID, MaxRulesPerScope)
		}
		total += len(sc.Rules)
		seen := map[string]string{}
		for j := range sc.Rules {
			r := &sc.Rules[j]
			if r.Action != ActionAllow && r.Action != ActionDeny {
				return fmt.Errorf("scope %s rule %d: action must be allow or deny", sc.ID, j)
			}
			key, err := r.normalize()
			if err != nil {
				return fmt.Errorf("scope %s rule %d: %w", sc.ID, j, err)
			}
			if prev, ok := seen[key]; ok && prev != r.Action {
				return fmt.Errorf("scope %s: %s is both allowed and denied", sc.ID, r.Source)
			}
			seen[key] = r.Action
			if r.Type == SourceCountry {
				used[r.Source] = true
			}
		}
	}
	if total > MaxRules {
		return fmt.Errorf("at most %d rules", MaxRules)
	}
	if len(used) > 0 {
		if s.Geo == nil || !geoVerPattern.MatchString(s.Geo.Version) {
			return errors.New("geo.version is required when a rule names a country")
		}
		if len(used) > MaxCountries {
			return fmt.Errorf("at most %d countries", MaxCountries)
		}
	}
	if s.Geo != nil {
		for cc, c := range s.Geo.Countries {
			if !countryPattern.MatchString(cc) || !shaPattern.MatchString(c.SHA256) || c.Ranges < 0 {
				return fmt.Errorf("geo.countries.%s: invalid entry", cc)
			}
		}
		for cc := range used {
			if _, ok := s.Geo.Countries[cc]; !ok {
				return fmt.Errorf("geo.countries has no entry for %s", cc)
			}
		}
	}
	return nil
}

// Countries returns the country codes the rules use, sorted.
func (s *Spec) Countries() []string {
	m := map[string]bool{}
	for _, sc := range s.Scopes {
		for _, r := range sc.Rules {
			if r.Type == SourceCountry {
				m[r.Source] = true
			}
		}
	}
	out := make([]string, 0, len(m))
	for cc := range m {
		out = append(out, cc)
	}
	slices.Sort(out)
	return out
}

// NextExpiry returns the earliest expires_at after now, or 0.
func (s *Spec) NextExpiry(now int64) int64 {
	var next int64
	for _, sc := range s.Scopes {
		for _, r := range sc.Rules {
			if r.ExpiresAt != nil && *r.ExpiresAt > now && (next == 0 || *r.ExpiresAt < next) {
				next = *r.ExpiresAt
			}
		}
	}
	return next
}

// normalize validates the source and returns a key that identifies it within a scope.
func (r *Rule) normalize() (string, error) {
	switch r.Type {
	case SourceIP:
		a, err := netip.ParseAddr(r.Source)
		if err != nil || a.Zone() != "" {
			return "", fmt.Errorf("source %q is not an IP address", r.Source)
		}
		return "ip:" + a.Unmap().String(), nil
	case SourceCIDR:
		p, err := netip.ParsePrefix(r.Source)
		if err != nil || p.Addr().Zone() != "" {
			return "", fmt.Errorf("source %q is not a CIDR block", r.Source)
		}
		return "cidr:" + p.Masked().String(), nil
	case SourceCountry:
		if !countryPattern.MatchString(r.Source) {
			return "", fmt.Errorf("source %q is not an ISO 3166-1 alpha-2 country code", r.Source)
		}
		return "country:" + r.Source, nil
	}
	return "", fmt.Errorf("type must be ip, cidr or country")
}

func protocols(p string) ([]int, error) {
	switch p {
	case ProtoTCP:
		return []int{0}, nil
	case ProtoUDP:
		return []int{1}, nil
	case ProtoBoth:
		return []int{0, 1}, nil
	}
	return nil, errors.New("protocol must be tcp, udp or both")
}

func protoName(i int) string { return []string{ProtoTCP, ProtoUDP}[i] }

// ParsePorts parses "*" (nil: all ports) or a comma separated list of ports and ranges, e.g. "80,443,8000-8100".
func ParsePorts(s string) ([]PortRange, error) {
	if s == "*" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	if s == "" || len(parts) > MaxPortItems {
		return nil, fmt.Errorf("ports must be * or 1-%d ports or ranges", MaxPortItems)
	}
	port := func(t string) (uint16, error) {
		n, err := strconv.Atoi(t)
		if err != nil || n < 1 || n > 65535 || t != strconv.Itoa(n) {
			return 0, fmt.Errorf("invalid port %q", t)
		}
		return uint16(n), nil
	}
	var out []PortRange
	for _, p := range parts {
		lo, hi, isRange := strings.Cut(p, "-")
		a, err := port(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = port(hi); err != nil {
				return nil, err
			}
			if b <= a {
				return nil, fmt.Errorf("invalid port range %q", p)
			}
		}
		for _, o := range out {
			if a <= o.To && o.From <= b {
				return nil, fmt.Errorf("port %q is listed twice", p)
			}
		}
		out = append(out, PortRange{a, b})
	}
	return out, nil
}
