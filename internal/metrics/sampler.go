package metrics

import (
	"context"
	"log/slog"
	"math"
	"net/netip"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/sshlog"
)

// DiscoverEvery is how often the installed service units are listed again.
const DiscoverEvery = 10 * time.Minute

// Sampler reads the host at grid instants. It keeps the previous counters (CPU, interfaces) between calls, so the
// deltas of an item cover exactly its own sampling interval. Not safe for concurrent use.
type Sampler struct {
	Host    Host
	Systemd Systemd
	Stat    StatFS // nil = statfs(2)
	Log     *slog.Logger
	// Mono returns a monotonic reading; replaceable in tests. Nil = time.Now (monotonic clock).
	Mono func() time.Time
	// NoServices and ExcludeServices are the local restriction (policy.toml [metrics]): no service states at all,
	// or none for the units matching a path.Match pattern, whatever the plan says. The caller may change them
	// between Sample calls.
	NoServices      bool
	ExcludeServices []string
	// NoPorts is the local switch policy.toml [metrics] ports = false: no ports section, whatever the plan says.
	NoPorts bool
	// Traffic returns the access log summary since its previous call (nil = nothing read); nil = no traffic
	// section. TrafficLogs returns the access log inventory.
	Traffic     func(periodSeconds int64) *accesslog.Traffic
	TrafficLogs func() []accesslog.LogInfo
	// SSH returns the failed SSH logins since its previous call (nil = not read yet); nil = no ssh section.
	SSH func(periodSeconds int64) *sshlog.Section
	// ProcessBudget bounds the process name lookup of listening sockets; 0 = ProcessScanBudget.
	ProcessBudget time.Duration

	prevCPU   *cpuReading
	prevNet   map[string]netReading
	unitsAt   time.Time
	unitsPlan string // plan sha the unit list was built for
	unitsExcl string // exclusion key the unit list was built for
	unitIDs   []string
	inventory Inventory
	procNames map[uint64]string // socket inode → process name ("" = not readable), kept while the socket lives
}

// UnknownState is the active_state reported for a unit the plan adds but systemd does not know (LoadState=not-found):
// its state is unknown, not inactive.
const UnknownState = "unknown"

func (s *Sampler) excluded(unit string) bool {
	for _, p := range s.ExcludeServices {
		if ok, _ := path.Match(p, unit); ok {
			return true
		}
	}
	return false
}

type cpuReading struct {
	times CPUTimes
	at    int64     // observed_at
	mono  time.Time // monotonic
}

type netReading struct {
	counters NetCounters
	at       int64
	mono     time.Time
}

func (s *Sampler) mono() time.Time {
	if s.Mono != nil {
		return s.Mono()
	}
	return time.Now()
}

func (s *Sampler) stat() StatFS {
	if s.Stat != nil {
		return s.Stat
	}
	return realStatfs
}

// period is the window between two readings: the grid distance when the monotonic clock agrees with it (±2 s),
// otherwise the monotonic distance (wall clock jumped). nil outside 1–3600 s.
func period(prevAt, at int64, prevMono, mono time.Time) *int64 {
	grid := at - prevAt
	m := int64(math.Round(mono.Sub(prevMono).Seconds()))
	p := grid
	if d := m - grid; d > 2 || d < -2 {
		p = m
	}
	if p < 1 || p > 3600 {
		return nil
	}
	return &p
}

// Inventory returns what the last Sample call found on the host.
func (s *Sampler) Inventory() Inventory {
	inv := s.inventory
	inv.Filesystems = append([]string{}, inv.Filesystems...)
	inv.Interfaces = append([]string{}, inv.Interfaces...)
	if inv.AccessLogs != nil {
		logs := append([]accesslog.LogInfo{}, *inv.AccessLogs...)
		inv.AccessLogs = &logs
	}
	if inv.Services != nil {
		inv.Services = append([]string{}, inv.Services...)
	}
	return inv
}

// Sample takes the readings that are due at the grid instant t under the plan. It returns nil when nothing is due.
// Filesystems, interfaces and service units are enumerated on every call (cheap) so the inventory stays current.
func (s *Sampler) Sample(ctx context.Context, t int64, plan *Schedule) *Sample {
	out := &Sample{ObservedAt: t}
	mono := s.mono()
	has := false

	// system: cpu + memory + load + uptime, together.
	if plan.Due(KindSystem, "", t) {
		if cpu, mem, up, ok := s.system(t, mono); ok {
			out.CPU, out.Memory, out.UptimeSeconds = cpu, mem, up
			has = true
		}
	}

	// filesystems
	mounts := s.Host.Mounts()
	s.inventory.Filesystems = make([]string, 0, len(mounts))
	for _, m := range mounts {
		s.inventory.Filesystems = append(s.inventory.Filesystems, m.Path)
		if !plan.Due(KindFilesystem, m.Path, t) {
			continue
		}
		if st, ok := statWithTimeout(s.stat(), s.Host.path(m.Path)); ok {
			out.Filesystems = append(out.Filesystems, FilesystemUsage(m, st))
		} else if s.Log != nil {
			s.Log.Debug("statfs failed or timed out; mount skipped", "mount", m.Path)
		}
	}

	// network
	counters := s.Host.NetDev()
	names := make([]string, 0, len(counters))
	for n := range counters {
		names = append(names, n)
	}
	ifaces := s.Host.SelectInterfaces(names)
	s.inventory.Interfaces = ifaces
	if s.prevNet == nil {
		s.prevNet = map[string]netReading{}
	}
	present := map[string]bool{}
	for _, n := range ifaces {
		present[n] = true
		if !plan.Due(KindInterface, n, t) {
			continue
		}
		cur := counters[n]
		var prev *NetCounters
		var p *int64
		if pr, ok := s.prevNet[n]; ok {
			prev, p = &pr.counters, period(pr.at, t, pr.mono, mono)
		}
		out.Network = append(out.Network, InterfaceDelta(n, prev, cur, p))
		s.prevNet[n] = netReading{counters: cur, at: t, mono: mono}
	}
	for n := range s.prevNet {
		if !present[n] {
			delete(s.prevNet, n) // interface gone: a later reappearance starts with null deltas
		}
	}

	// services
	if svc := s.services(ctx, t, plan, mono); svc != nil {
		out.Services = svc
	}

	// ports
	if !s.NoPorts && plan.Due(KindPorts, "", t) {
		out.Ports = s.ports()
		has = true
	}

	// traffic: the summary of the access lines read since the previous traffic instant
	s.inventory.AccessLogs = nil
	if s.Traffic != nil && plan.Interval(KindTraffic, "") > 0 {
		logs := []accesslog.LogInfo{}
		if s.TrafficLogs != nil {
			logs = append(logs, s.TrafficLogs()...)
		}
		s.inventory.AccessLogs = &logs
		if plan.Due(KindTraffic, "", t) {
			if tr := s.Traffic(int64(plan.Interval(KindTraffic, ""))); tr != nil {
				out.Traffic = tr
				has = true
			}
		}
	}

	// ssh: the failed logins since the previous ssh instant; an empty section says that there were none
	if s.SSH != nil && plan.Due(KindSSH, "", t) {
		if sec := s.SSH(int64(plan.Interval(KindSSH, ""))); sec != nil {
			out.SSH = sec
			has = true
		}
	}

	// services: null alone says nothing new; it rides along with the other sections.
	if !has && len(out.Filesystems) == 0 && len(out.Network) == 0 && (out.Services == nil || out.Services.Units == nil) {
		return nil
	}
	return out
}

func (s *Sampler) system(t int64, mono time.Time) (*CPU, *Memory, *int64, bool) {
	mem, err := s.Host.Memory()
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("cannot read memory counters", "err", err)
		}
		return nil, nil, nil, false
	}
	l1, l5, l15, err := s.Host.Load()
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("cannot read load average", "err", err)
		}
		return nil, nil, nil, false
	}
	cpu := &CPU{Cores: s.Host.Cores(), Load1: round2(l1), Load5: round2(l5), Load15: round2(l15)}
	if times, err := s.Host.CPUTimes(); err == nil {
		if prev := s.prevCPU; prev != nil {
			if p := period(prev.at, t, prev.mono, mono); p != nil {
				if u, io, st, ok := CPUPercents(prev.times, times); ok {
					cpu.PeriodSeconds, cpu.UsagePercent, cpu.IowaitPercent, cpu.StealPercent = p, &u, &io, &st
				}
			}
		}
		s.prevCPU = &cpuReading{times: times, at: t, mono: mono}
	} else if s.Log != nil {
		s.Log.Warn("cannot read CPU counters", "err", err)
	}
	var up *int64
	if v, err := s.Host.Uptime(); err == nil {
		up = &v
	}
	return cpu, &mem, up, true
}

// ports reads the socket tables and names the listening processes. Names are cached per socket inode, so the
// /proc/<pid>/fd walk only runs when a listener appeared since the last reading. An inode a complete walk did not find
// (another user's process, without root) is remembered as unreadable and not looked up again while it lives.
func (s *Sampler) ports() *Ports {
	lo, hi := s.Host.EphemeralRange()
	p, inodes := BuildPorts(s.Host.Sockets(), lo, hi)
	live := map[uint64]bool{}
	wanted := map[uint64]bool{}
	for _, list := range inodes {
		for _, ino := range list {
			live[ino] = true
			if _, ok := s.procNames[ino]; !ok {
				wanted[ino] = true
			}
		}
	}
	if s.procNames == nil {
		s.procNames = map[uint64]string{}
	}
	for ino := range s.procNames {
		if !live[ino] {
			delete(s.procNames, ino)
		}
	}
	if len(wanted) > 0 {
		budget := s.ProcessBudget
		if budget <= 0 {
			budget = ProcessScanBudget
		}
		found, complete := s.Host.ProcessNames(wanted, budget)
		for ino := range wanted {
			if name, ok := found[ino]; ok {
				s.procNames[ino] = name
			} else if complete {
				s.procNames[ino] = ""
			}
		}
	}
	for i := range p.Listeners {
		l := &p.Listeners[i]
		addr, _ := netip.ParseAddr(l.Address)
		for _, ino := range inodes[listenerKey{l.Protocol, addr, uint16(l.Port)}] {
			if name := s.procNames[ino]; name != "" {
				l.Process = &name
				break
			}
		}
	}
	return p
}

// services refreshes the unit list when needed and reads the states of the units that are due. It returns
// ServiceStates{nil} (JSON null) when systemd is not available and a service would have been due, and nil when no
// unit is due.
func (s *Sampler) services(ctx context.Context, t int64, plan *Schedule, mono time.Time) *ServiceStates {
	if s.NoServices {
		// Switched off locally: an empty (not null) inventory, so the API removes the stored unit states.
		s.inventory.Services, s.unitIDs, s.unitsAt = []string{}, nil, time.Time{}
		return nil
	}
	if !s.Systemd.Available() {
		s.inventory.Services = nil
		s.unitIDs = nil
		if plan.Interval(KindService, "") > 0 && plan.Due(KindService, "", t) {
			return &ServiceStates{}
		}
		return nil
	}
	if s.unitsAt.IsZero() || mono.Sub(s.unitsAt) >= DiscoverEvery || s.unitsPlan != plan.SHA256 || s.unitsExcl != s.exclusionKey() {
		s.refreshUnits(ctx, plan, mono)
	}
	var due []string
	for _, u := range s.unitIDs {
		if plan.Due(KindService, u, t) {
			due = append(due, u)
		}
	}
	if len(due) == 0 {
		return nil
	}
	states, err := s.Systemd.Show(ctx, due)
	if err != nil || len(states) != len(due) {
		if s.Log != nil {
			s.Log.Warn("cannot read service states", "err", err)
		}
		return nil
	}
	list := make([]Service, 0, len(due))
	for i, st := range states {
		if st.ActiveState == "" || !stateRe.MatchString(st.ActiveState) {
			continue
		}
		sv := Service{Unit: due[i], ActiveState: st.ActiveState}
		if stateRe.MatchString(st.SubState) {
			sv.SubState = st.SubState
		}
		if st.LoadState == "not-found" {
			// A unit added on the watch list that is not installed here: not an error, and not "inactive" either.
			sv.ActiveState, sv.SubState = UnknownState, "not-found"
		}
		list = append(list, sv)
	}
	if len(list) == 0 {
		return nil
	}
	return &ServiceStates{Units: list}
}

// refreshUnits builds the watched unit list: installed candidates (LoadState=loaded) plus the units the plan adds,
// named by their canonical Id (aliases such as sshd.service → ssh.service collapse into one unit).
func (s *Sampler) refreshUnits(ctx context.Context, plan *Schedule, mono time.Time) {
	excl := s.exclusionKey()
	found, err := s.Systemd.Discover(ctx)
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("cannot list service units", "err", err)
		}
		if !s.unitsAt.IsZero() && s.unitsPlan == plan.SHA256 && s.unitsExcl == excl {
			s.unitsAt = mono // keep the previous list; try again after DiscoverEvery
			return
		}
	}
	added := plan.AddedServices()
	sort.Strings(added)
	want := make([]string, 0, len(found)+len(added))
	for _, u := range found {
		if !s.excluded(u) {
			want = append(want, u)
		}
	}
	isAdded := map[string]bool{}
	for _, u := range added {
		if ValidUnit(u) && !s.excluded(u) {
			isAdded[u] = true
			want = append(want, u)
		}
	}
	states, err := s.Systemd.Show(ctx, want)
	if err != nil || len(states) != len(want) {
		if s.Log != nil {
			s.Log.Warn("cannot read service units", "err", err)
		}
		s.unitsAt = mono
		return
	}
	seen := map[string]bool{}
	var ids []string
	for i, st := range states {
		id := st.ID
		if !ValidUnit(id) {
			id = want[i]
		}
		if seen[id] || (st.LoadState != "loaded" && !isAdded[want[i]]) || s.excluded(id) {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	// User-added units first so the limit never drops them, then the candidates.
	sort.SliceStable(ids, func(i, j int) bool { return isAdded[ids[i]] && !isAdded[ids[j]] })
	if len(ids) > MaxServices {
		ids = ids[:MaxServices]
	}
	sort.Strings(ids)
	s.unitIDs = ids
	s.inventory.Services = append([]string{}, ids...)
	s.unitsAt, s.unitsPlan, s.unitsExcl = mono, plan.SHA256, excl
}

// exclusionKey identifies the current local exclusion so a change rebuilds the unit list at once.
func (s *Sampler) exclusionKey() string { return strings.Join(s.ExcludeServices, "\n") }
