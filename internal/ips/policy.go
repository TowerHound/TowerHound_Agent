// Package ips scores the attack evidence the access logs show per visitor address and decides which addresses would be
// blocked (agent protocol §18).
//
// This version only observes: it changes nothing on the server and has no code path that could block an address. The
// result is a list of decisions ("this address would have been blocked, for this long, because of this evidence") that
// goes to the panel with the heartbeat, so the rules can be judged on real traffic before blocking is ever switched on.
//
// The policy (mode, scoring, exempt addresses) comes from the panel as a signed ips_policy command. policy.toml
// [ips] enabled = false on the server wins over it.
package ips

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
)

// Modes. There is no blocking mode: an agent that does not know a mode rejects the policy.
const (
	ModeOff     = "off"
	ModeObserve = "observe"
)

// MaxExempt is the most entries all exempt lists may hold together.
const MaxExempt = 20000

// Policy is the args object of ips_policy.
type Policy struct {
	// Version identifies the policy (sha256 computed by the API); the agent reports it back in the heartbeat.
	Version   string  `json:"version"`
	Mode      string  `json:"mode"`
	Scoring   Scoring `json:"scoring"`
	Durations []int64 `json:"durations"` // block length of the first, second, ... offence in seconds
	Exempt    Exempt  `json:"exempt"`
}

// Scoring are the thresholds. They are part of the policy so they can be tuned on observed data without an agent
// release; ParsePolicy bounds them.
type Scoring struct {
	Window        int64 `json:"window"`         // seconds in which evidence adds up
	Threshold     int   `json:"threshold"`      // score from which an address would be blocked
	MinRequests   int   `json:"min_requests"`   // different attack requests needed at least
	LoginAttempts int64 `json:"login_attempts"` // login POSTs in the window that count as password guessing
	PointsHigh    int   `json:"points_high"`    // web shells, command injection, attack tools
	PointsMedium  int   `json:"points_medium"`  // SQL injection, XSS, traversal, file inclusion
	PointsLow     int   `json:"points_low"`     // looking for configuration and backup files
}

// Exempt lists the addresses and networks that are never scored, by reason. The agent adds the server's own
// addresses, private networks and the Cloudflare ranges itself.
type Exempt struct {
	Panel  []string `json:"panel"`  // addresses the organization's users opened the panel from
	Server []string `json:"server"` // the server's public address as the API sees it
	Bots   []string `json:"bots"`   // published address lists of search engine crawlers
	Allow  []string `json:"allow"`  // the user's own list
}

var versionPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParsePolicy decodes and validates ips_policy args. Unknown fields are rejected (protocol §6.4).
func ParsePolicy(raw []byte) (*Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid ips_policy args: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("extra data after args")
	}
	if !versionPattern.MatchString(p.Version) {
		return nil, errors.New("version must be a sha256")
	}
	if p.Mode != ModeOff && p.Mode != ModeObserve {
		return nil, fmt.Errorf("unknown mode %q", p.Mode)
	}
	s := p.Scoring
	for _, c := range []struct {
		name      string
		v, lo, hi int64
	}{
		{"window", s.Window, 60, 3600},
		{"threshold", int64(s.Threshold), 50, 1000},
		// One request must never be enough, whatever the panel sends.
		{"min_requests", int64(s.MinRequests), 2, 100},
		{"login_attempts", s.LoginAttempts, 5, 1000},
		{"points_high", int64(s.PointsHigh), 1, 100},
		{"points_medium", int64(s.PointsMedium), 1, 100},
		{"points_low", int64(s.PointsLow), 0, 100},
	} {
		if c.v < c.lo || c.v > c.hi {
			return nil, fmt.Errorf("scoring.%s must be between %d and %d", c.name, c.lo, c.hi)
		}
	}
	if len(p.Durations) == 0 || len(p.Durations) > 10 {
		return nil, errors.New("durations must have 1 to 10 entries")
	}
	for _, d := range p.Durations {
		if d < 60 || d > 30*86400 {
			return nil, errors.New("durations must be between 60 seconds and 30 days")
		}
	}
	if _, err := p.Exempt.compile(); err != nil {
		return nil, err
	}
	return &p, nil
}

// prefixSet answers "is this address in one of the networks" with one map lookup per prefix length in use.
type prefixSet struct {
	bits [2][]int // distinct prefix lengths: IPv4, IPv6
	set  map[netip.Prefix]string
}

func newPrefixSet() *prefixSet { return &prefixSet{set: map[netip.Prefix]string{}} }

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// add takes a network. IPv6 is judged per /64, so an exempt address inside one exempts all of it.
func (s *prefixSet) add(p netip.Prefix, reason string) {
	if p.Addr().Is6() && p.Bits() > sourceBits {
		p = netip.PrefixFrom(p.Addr(), sourceBits)
	}
	p = p.Masked()
	if _, ok := s.set[p]; ok {
		return
	}
	s.set[p] = reason
	f := family(p.Addr())
	for _, b := range s.bits[f] {
		if b == p.Bits() {
			return
		}
	}
	s.bits[f] = append(s.bits[f], p.Bits())
}

// find returns the reason of a network that holds a ("" for none).
func (s *prefixSet) find(a netip.Addr) string {
	for _, b := range s.bits[family(a)] {
		if p, err := a.Prefix(b); err == nil {
			if r, ok := s.set[p]; ok {
				return r
			}
		}
	}
	return ""
}

// Reasons an address is exempt.
const (
	ExemptPanel      = "panel"
	ExemptServer     = "server"
	ExemptBot        = "bot"
	ExemptAllow      = "allow"
	ExemptPrivate    = "private"
	ExemptCloudflare = "cloudflare"
)

func (e Exempt) compile() (*prefixSet, error) {
	if len(e.Panel)+len(e.Server)+len(e.Bots)+len(e.Allow) > MaxExempt {
		return nil, fmt.Errorf("at most %d exempt entries", MaxExempt)
	}
	out := newPrefixSet()
	// The user's own list first: it names the reason when an address is on several lists.
	for _, l := range []struct {
		reason string
		items  []string
	}{{ExemptAllow, e.Allow}, {ExemptPanel, e.Panel}, {ExemptServer, e.Server}, {ExemptBot, e.Bots}} {
		for _, s := range l.items {
			p, err := parseNetwork(s)
			if err != nil {
				return nil, fmt.Errorf("exempt.%s: %q is not an address or network", l.reason, s)
			}
			out.add(p, l.reason)
		}
	}
	return out, nil
}

func parseNetwork(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return netip.Prefix{}, errors.New("zone")
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("IPv4-mapped network")
	}
	return p.Masked(), nil
}

var (
	sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10") // carrier-grade NAT, also overlay networks
	translatedIPv4     = netip.MustParsePrefix("64:ff9b::/96")  // NAT64: a single /64 stands for all of IPv4
)

// builtinExempt returns why an address is never scored on any server ("" when it can be).
func builtinExempt(a netip.Addr) string {
	switch {
	case a.IsLoopback(), a.IsPrivate(), a.IsLinkLocalUnicast(), a.IsUnspecified(), a.IsMulticast(),
		sharedAddressSpace.Contains(a), translatedIPv4.Contains(a):
		return ExemptPrivate
	case accesslog.IsCloudflare(a):
		return ExemptCloudflare
	}
	return ""
}
