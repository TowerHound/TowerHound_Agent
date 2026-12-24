package metrics

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Monitor kinds (protocol §14.7).
const (
	KindSystem     = "system"
	KindFilesystem = "filesystem"
	KindInterface  = "interface"
	KindService    = "service"
	KindPorts      = "ports"   // open ports and connections (§15); one switch, no targets
	KindTraffic    = "traffic" // site traffic from the access logs (§16); one switch, no targets
	KindSSH        = "ssh"     // failed SSH logins (§19); one switch, no targets
)

// AllowedIntervals are the sampling intervals a plan may use: all divide an hour and are multiples of the 15 s grid.
var AllowedIntervals = []int{15, 30, 60, 120, 300, 600, 900, 1800, 3600}

// Grid is the sampling grid in seconds (observed_at % Grid == 0).
const Grid = 15

// DefaultSendInterval is the batch send interval when there is no plan.
const DefaultSendInterval = 300

// kindLimits are the lower bound and default interval of each kind.
var kindLimits = map[string]struct{ Min, Default int }{
	KindSystem:     {15, 60},
	KindFilesystem: {60, 300},
	KindInterface:  {15, 60},
	KindService:    {15, 60},
	KindPorts:      {60, 300},
	KindTraffic:    {60, 300},
	KindSSH:        {60, 300},
}

// offUnlessListed are kinds an older API does not know: without their key in the plan defaults they are not sampled,
// so the agent never sends a sample that API would reject (a ports-only sample, §15.1).
var offUnlessListed = map[string]bool{KindPorts: true, KindTraffic: true, KindSSH: true}

// sectionKinds are sampled as a whole: a plan has no items for them.
var sectionKinds = map[string]bool{KindSystem: true, KindPorts: true, KindTraffic: true, KindSSH: true}

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// PlanItem is a per-item override.
type PlanItem struct {
	Kind     string `json:"kind"`
	Target   string `json:"target"`
	Interval *int   `json:"interval"`
	Enabled  bool   `json:"enabled"`
}

// Plan is the monitoring plan as sent by the API in the heartbeat response (protocol §5.2 metrics_plan, §14.7).
type Plan struct {
	SHA256       string          `json:"sha256"`
	SendInterval int             `json:"send_interval"`
	Defaults     map[string]*int `json:"defaults"`
	Items        []PlanItem      `json:"items"`
}

// Schedule is a plan clamped to the allowed values, ready for lookups. Item maps hold the interval of an item, or 0
// when the item is disabled.
type Schedule struct {
	SHA256       string // empty for the built-in default plan
	SendInterval int
	defaults     map[string]int // 0 = kind disabled (only explicitly enabled items are sampled)
	items        map[string]map[string]int
}

// DefaultSchedule is used when there is no plan (older API, or the plan file is missing or unreadable).
func DefaultSchedule() *Schedule {
	return (&Plan{}).Schedule()
}

// ParsePlan decodes a plan object. It rejects objects without a valid sha256 (the agent only compares it).
func ParsePlan(b []byte) (*Plan, error) {
	var p Plan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("cannot decode monitoring plan: %w", err)
	}
	if !shaRe.MatchString(p.SHA256) {
		return nil, errors.New("monitoring plan has no valid sha256")
	}
	return &p, nil
}

// LoadPlan reads the stored plan; a missing file returns (nil, nil).
func LoadPlan(path string) (*Plan, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ParsePlan(b)
}

// SavePlan stores the plan object exactly as received (0600).
func SavePlan(path string, raw []byte) error {
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}

// Clamp rounds an interval to an allowed value: below the kind's lower bound → the lower bound, a value that is not
// in the list → the next larger allowed value, above an hour → an hour. A plan the API would never send must not
// strain the agent or the storage.
func Clamp(kind string, v int) int {
	lo := kindLimits[kind].Min
	if lo == 0 {
		lo = AllowedIntervals[0]
	}
	v = max(v, lo)
	for _, a := range AllowedIntervals {
		if a >= v {
			return a
		}
	}
	return AllowedIntervals[len(AllowedIntervals)-1]
}

// Schedule clamps the plan and builds the lookup tables.
func (p *Plan) Schedule() *Schedule {
	s := &Schedule{SHA256: p.SHA256, defaults: map[string]int{}, items: map[string]map[string]int{}}
	s.SendInterval = DefaultSendInterval
	if p.SendInterval > 0 {
		// The send interval also sits on the grid; a batch at least every minute, at most every hour.
		s.SendInterval = Clamp(KindFilesystem, p.SendInterval)
	}
	for kind, lim := range kindLimits {
		s.items[kind] = map[string]int{}
		v, present := p.Defaults[kind]
		switch {
		case !present && offUnlessListed[kind]:
			s.defaults[kind] = 0
		case !present:
			s.defaults[kind] = lim.Default
		case v == nil && kind == KindSystem: // system metrics cannot be disabled
			s.defaults[kind] = lim.Default
		case v == nil:
			s.defaults[kind] = 0
		default:
			s.defaults[kind] = Clamp(kind, *v)
		}
	}
	for _, it := range p.Items {
		m, ok := s.items[it.Kind]
		if !ok || it.Target == "" || sectionKinds[it.Kind] {
			continue
		}
		switch {
		case !it.Enabled:
			m[it.Target] = 0
		case it.Interval != nil:
			m[it.Target] = Clamp(it.Kind, *it.Interval)
		case s.defaults[it.Kind] > 0:
			m[it.Target] = s.defaults[it.Kind]
		default:
			m[it.Target] = kindLimits[it.Kind].Default
		}
	}
	return s
}

// Interval returns the sampling interval of an item (target "" for the kinds without targets); 0 means the item is not sampled.
func (s *Schedule) Interval(kind, target string) int {
	if sectionKinds[kind] {
		return s.defaults[kind]
	}
	if v, ok := s.items[kind][target]; ok {
		return v
	}
	return s.defaults[kind]
}

// Due reports whether the item is sampled at the grid instant t.
func (s *Schedule) Due(kind, target string, t int64) bool {
	n := s.Interval(kind, target)
	return n > 0 && t%int64(n) == 0
}

// AddedServices returns the units the plan enables explicitly (watched even if they are not on the candidate list).
func (s *Schedule) AddedServices() []string {
	var out []string
	for unit, n := range s.items[KindService] {
		if n > 0 {
			out = append(out, unit)
		}
	}
	return out
}

// ServiceDisabled reports whether the plan does not sample a unit (switched off, or the kind is off).
func (s *Schedule) ServiceDisabled(unit string) bool {
	return s.Interval(KindService, unit) == 0
}
