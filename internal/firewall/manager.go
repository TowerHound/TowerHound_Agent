package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Events (heartbeat firewall.events[].event).
const (
	EventApplied       = "applied"
	EventConfirmed     = "confirmed"
	EventRolledBack    = "rolled_back"
	EventSuperseded    = "superseded"
	EventFailed        = "failed"
	EventDriftRepaired = "drift_repaired"
	EventExpired       = "expired"
	EventDisabled      = "disabled"
	EventEnabled       = "enabled"
)

// Rollback and drift reasons.
const (
	ReasonAPIUnreachable = "api_unreachable"
	ReasonNotConfirmed   = "not_confirmed"
	ReasonUser           = "user"
	ReasonReboot         = "reboot"
	ReasonLocalOff       = "local_off"
	ReasonNftError       = "nft_error"
	ReasonAuto           = "auto"
	ReasonMissing        = "missing"
	ReasonModified       = "modified"
	ReasonPolicy         = "policy"
	ReasonLocal          = "local"
)

// Guard stages.
const (
	StageAuto = "auto"
	StageUser = "user"
)

// Error codes returned for firewall commands (protocol §17.4).
const (
	CodeUnsupported    = "firewall_unsupported"
	CodeDisabled       = "policy_denied"
	CodeInvalidArgs    = "invalid_args"
	CodeStaleRevision  = "stale_revision"
	CodeGeoUnavailable = "geo_unavailable"
	CodeGuard          = "guard_unavailable"
	CodeNft            = "nft_error"
	CodeNotPending     = "not_pending"
)

// GuardGrace is added to a deadline before the systemd timer fires, so the agent normally decides first.
const GuardGrace = 5 * time.Second

// MaxEvents bounds the undelivered event list.
const MaxEvents = 50

// DriftInterval is how often the table is compared with what the agent loaded.
const DriftInterval = 60 * time.Second

// Error is a firewall command failure with a protocol code.
type Error struct{ Code, Message string }

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Scheduler starts a transient timer that runs argv once after delay, outside the agent's unit.
type Scheduler interface {
	ScheduleGuard(ctx context.Context, unit string, delay time.Duration, argv []string) error
}

// Applied is a rule set loaded into the kernel.
type Applied struct {
	Revision    int64           `json:"revision"`
	Spec        json.RawMessage `json:"spec"`
	Script      string          `json:"script"` // file name in the firewall directory
	AppliedAt   int64           `json:"applied_at"`
	ConfirmedAt int64           `json:"confirmed_at,omitempty"`
	Elements4   int             `json:"elements4"`
	Elements6   int             `json:"elements6"`
	Empty       bool            `json:"empty"`
}

// Pending is an applied rule set waiting for confirmation.
type Pending struct {
	Applied
	Confirm      string `json:"confirm"`
	AutoDeadline int64  `json:"auto_deadline"`
	UserDeadline int64  `json:"user_deadline,omitempty"`
	AutoOK       bool   `json:"auto_ok"`
	BootID       string `json:"boot_id"`
	// AppliedNS is the load time in nanoseconds: only a heartbeat started after it proves the API is reachable.
	AppliedNS int64 `json:"applied_ns"`
}

// State is the firewall state file (firewall/state.json). The agent and the guard both write it, under a lock.
type State struct {
	Confirmed   *Applied            `json:"confirmed"`
	Pending     *Pending            `json:"pending"`
	Fingerprint string              `json:"fingerprint"`
	LocalOff    bool                `json:"local_off"`
	Suspended   string              `json:"suspended,omitempty"` // policy|local while the table is removed
	Drift       api.FirewallDrift   `json:"drift"`
	Events      []api.FirewallEvent `json:"events"`
	Seq         int64               `json:"seq"`
}

// Active returns the rule set that should be loaded: the pending one, else the confirmed one.
func (s *State) Active() *Applied {
	if s.Pending != nil {
		return &s.Pending.Applied
	}
	return s.Confirmed
}

// Manager owns the towerhound table.
type Manager struct {
	Dir   string
	NFT   NFT
	Timer Scheduler
	// GuardArgv builds the guard command line for a revision and stage.
	GuardArgv func(revision int64, stage string) []string
	// FetchGeo downloads a country list (GET /agent/v1/firewall/geo/{version}/{cc}).
	FetchGeo func(ctx context.Context, version, cc string) ([]byte, error)
	// Disabled returns "policy" when policy.toml switches the feature off, else "".
	Disabled func() string
	// Unsupported returns the reason the feature cannot run here, or "".
	Unsupported func(ctx context.Context) string
	// HostFirewalls lists the host firewalls (cached by the caller).
	HostFirewalls func(ctx context.Context) []HostFirewall
	Version       func(ctx context.Context) string
	BootID        func() string
	Now           func() time.Time
	Log           *slog.Logger

	mu         sync.Mutex
	lastDrift  time.Time
	autoLoaded bool // the table of the automatically blocked addresses may exist

	// The list of known bad addresses (list.go).
	listThere   bool   // its table may exist
	listID      string // what is loaded
	listLoaded  *ListLoaded
	listRenewed time.Time
	listUntil   int64 // when an allow rule that is part of it expires; 0 = never
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) bootID() string {
	if m.BootID != nil {
		return m.BootID()
	}
	return BootID()
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

func (m *Manager) stateFile() string { return filepath.Join(m.Dir, "state.json") }

// lock takes the in-process mutex and an exclusive flock shared with the guard process.
func (m *Manager) lock() (func(), error) {
	m.mu.Lock()
	if err := os.MkdirAll(filepath.Join(m.Dir, "geo"), 0o700); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(m.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		m.mu.Unlock()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
		m.mu.Unlock()
	}, nil
}

func (m *Manager) load() (*State, error) {
	b, err := os.ReadFile(m.stateFile())
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("firewall state: %w", err)
	}
	return &s, nil
}

func (m *Manager) save(s *State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(m.stateFile(), b, 0o600)
}

func (m *Manager) event(s *State, rev int64, ev, reason string) {
	s.Seq++
	s.Events = append(s.Events, api.FirewallEvent{Seq: s.Seq, Revision: rev, Event: ev, Reason: reason, At: m.now().Unix()})
	if n := len(s.Events); n > MaxEvents {
		s.Events = append([]api.FirewallEvent(nil), s.Events[n-MaxEvents:]...)
	}
	m.log().Info("firewall "+ev, "revision", rev, "reason", reason)
}

// disabledBy returns why the table must not be loaded: "local" (firewall off), "policy" or "".
func (m *Manager) disabledBy(s *State) string {
	if s.LocalOff {
		return ReasonLocal
	}
	if m.Disabled != nil {
		return m.Disabled()
	}
	return ""
}

// Result is the firewall_apply / confirm / rollback result object.
type Result struct {
	Revision  int64  `json:"revision"`
	State     string `json:"state"` // pending | confirmed | rolled_back
	Confirm   string `json:"confirm,omitempty"`
	Elements4 int    `json:"elements_ipv4"`
	Elements6 int    `json:"elements_ipv6"`
	LoadMS    int64  `json:"load_ms,omitempty"`
	// Deadlines of the pending rule set.
	AutoDeadline int64 `json:"auto_deadline,omitempty"`
	UserDeadline int64 `json:"user_deadline,omitempty"`
}

// Apply loads a rule set and starts the confirmation window.
func (m *Manager) Apply(ctx context.Context, spec *Spec) (*Result, *Error) {
	if m.Unsupported != nil {
		if r := m.Unsupported(ctx); r != "" {
			return nil, fail(CodeUnsupported, "port access rules are not supported on this server (%s)", r)
		}
	}
	unlock, err := m.lock()
	if err != nil {
		return nil, fail(CodeNft, "firewall state is not available: %v", err)
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return nil, fail(CodeNft, "%v", err)
	}
	if by := m.disabledBy(s); by != "" {
		return nil, fail(CodeDisabled, "port access rules are switched off on this server (%s)", by)
	}
	if s.Confirmed != nil && spec.Revision < s.Confirmed.Revision {
		return nil, fail(CodeStaleRevision, "revision %d is older than the confirmed revision %d", spec.Revision, s.Confirmed.Revision)
	}
	geo, gerr := m.geoLists(ctx, spec)
	if gerr != nil {
		return nil, gerr
	}
	now := m.now()
	comp, err := Compile(spec, geo, now.Unix())
	if err != nil {
		return nil, fail(CodeInvalidArgs, "%v", err)
	}
	raw, _ := json.Marshal(spec)
	script := fmt.Sprintf("rev-%d.nft", spec.Revision)
	if err := fsutil.WriteFileAtomic(filepath.Join(m.Dir, script), []byte(comp.Script), 0o600); err != nil {
		return nil, fail(CodeNft, "could not write the rule set: %v", err)
	}

	p := &Pending{
		Applied: Applied{Revision: spec.Revision, Spec: raw, Script: script, AppliedAt: now.Unix(),
			Elements4: comp.Elements4, Elements6: comp.Elements6, Empty: comp.Empty},
		Confirm:      spec.Confirm,
		AutoDeadline: now.Add(time.Duration(spec.AutoTimeout) * time.Second).Unix(),
		BootID:       m.bootID(),
		AppliedNS:    now.UnixNano(),
	}
	if spec.Confirm == ConfirmUser {
		p.UserDeadline = now.Add(time.Duration(spec.ConfirmTimeout) * time.Second).Unix()
	}

	// The guard must exist before the rules are loaded: if it cannot be scheduled, nothing is changed.
	type stage struct {
		name     string
		deadline int64
	}
	stages := []stage{{StageAuto, p.AutoDeadline}}
	if p.UserDeadline > 0 {
		stages = append(stages, stage{StageUser, p.UserDeadline})
	}
	for _, st := range stages {
		stage, deadline := st.name, st.deadline
		unit := fmt.Sprintf("towerhound-firewall-guard-%d-%s-%d", spec.Revision, stage, now.Unix())
		delay := time.Until(time.Unix(deadline, 0)) + GuardGrace
		if m.Now != nil {
			delay = time.Unix(deadline, 0).Sub(now) + GuardGrace
		}
		if err := m.Timer.ScheduleGuard(ctx, unit, delay, m.GuardArgv(spec.Revision, stage)); err != nil {
			return nil, fail(CodeGuard, "the rollback timer could not be scheduled, so no rule was changed: %v", err)
		}
	}

	prev := s.Pending
	s.Pending = p
	if err := m.save(s); err != nil {
		return nil, fail(CodeNft, "could not save the firewall state: %v", err)
	}
	start := time.Now()
	if err := m.NFT.Load(ctx, comp.Script); err != nil {
		// nft -f is one transaction: the previous table is still in place.
		s.Pending = prev
		m.event(s, spec.Revision, EventFailed, ReasonNftError)
		_ = m.save(s)
		_ = os.Remove(filepath.Join(m.Dir, script))
		return nil, fail(CodeNft, "%v", err)
	}
	loadMS := time.Since(start).Milliseconds()
	if prev != nil && prev.Revision != spec.Revision {
		m.event(s, prev.Revision, EventSuperseded, "")
		m.removeScript(s, prev.Script)
	}
	s.Fingerprint = m.fingerprint(ctx, comp.Empty)
	m.event(s, spec.Revision, EventApplied, "")
	if err := m.save(s); err != nil {
		m.log().Error("could not save the firewall state", "err", err)
	}
	return &Result{Revision: spec.Revision, State: "pending", Confirm: spec.Confirm, Elements4: comp.Elements4,
		Elements6: comp.Elements6, LoadMS: loadMS, AutoDeadline: p.AutoDeadline, UserDeadline: p.UserDeadline}, nil
}

// fingerprint returns the structure digest after a load; "" when the table is expected to be absent.
func (m *Manager) fingerprint(ctx context.Context, empty bool) string {
	if empty {
		return ""
	}
	fp, err := m.NFT.Fingerprint(ctx)
	if err != nil {
		m.log().Warn("could not read the firewall table back", "err", err)
		return ""
	}
	return fp
}

// removeScript deletes a rule set file unless the confirmed rule set still uses it.
func (m *Manager) removeScript(s *State, name string) {
	if name == "" || (s.Confirmed != nil && s.Confirmed.Script == name) || (s.Pending != nil && s.Pending.Script == name) {
		return
	}
	_ = os.Remove(filepath.Join(m.Dir, name))
}

// Confirm keeps the pending rule set (firewall_confirm).
func (m *Manager) Confirm(ctx context.Context, revision int64) (*Result, *Error) {
	unlock, err := m.lock()
	if err != nil {
		return nil, fail(CodeNft, "%v", err)
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return nil, fail(CodeNft, "%v", err)
	}
	if s.Pending == nil || s.Pending.Revision != revision {
		if s.Confirmed != nil && s.Confirmed.Revision == revision && s.Pending == nil {
			return resultOf(s.Confirmed, "confirmed"), nil
		}
		return nil, fail(CodeNotPending, "revision %d is not waiting for confirmation", revision)
	}
	m.promote(s, ReasonUser)
	if err := m.save(s); err != nil {
		return nil, fail(CodeNft, "could not save the firewall state: %v", err)
	}
	return resultOf(s.Confirmed, "confirmed"), nil
}

func resultOf(a *Applied, state string) *Result {
	return &Result{Revision: a.Revision, State: state, Elements4: a.Elements4, Elements6: a.Elements6}
}

func (m *Manager) promote(s *State, reason string) {
	p := s.Pending
	old := s.Confirmed
	c := p.Applied
	c.ConfirmedAt = m.now().Unix()
	s.Confirmed, s.Pending = &c, nil
	if old != nil && old.Script != c.Script {
		m.removeScript(s, old.Script)
	}
	m.pruneGeo(s)
	m.event(s, c.Revision, EventConfirmed, reason)
}

// Rollback restores the confirmed rule set in place of the pending one (firewall_rollback).
func (m *Manager) Rollback(ctx context.Context, revision int64) (*Result, *Error) {
	unlock, err := m.lock()
	if err != nil {
		return nil, fail(CodeNft, "%v", err)
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return nil, fail(CodeNft, "%v", err)
	}
	if s.Pending == nil || s.Pending.Revision != revision {
		return nil, fail(CodeNotPending, "revision %d is not waiting for confirmation", revision)
	}
	if err := m.rollback(ctx, s, ReasonUser); err != nil {
		return nil, fail(CodeNft, "%v", err)
	}
	return &Result{Revision: revision, State: "rolled_back"}, nil
}

// rollback loads the confirmed rule set (or removes the table) and drops the pending one. The state is saved.
func (m *Manager) rollback(ctx context.Context, s *State, reason string) error {
	p := s.Pending
	if err := m.loadApplied(ctx, s.Confirmed); err != nil {
		m.event(s, p.Revision, EventFailed, ReasonNftError)
		_ = m.save(s)
		return err
	}
	s.Pending = nil
	s.Fingerprint = ""
	if s.Confirmed != nil {
		s.Fingerprint = m.fingerprint(ctx, s.Confirmed.Empty)
	}
	m.removeScript(s, p.Script)
	m.event(s, p.Revision, EventRolledBack, reason)
	return m.save(s)
}

// loadApplied loads a stored rule set; nil removes the table.
func (m *Manager) loadApplied(ctx context.Context, a *Applied) error {
	if a == nil || a.Empty {
		return m.NFT.Delete(ctx)
	}
	b, err := os.ReadFile(filepath.Join(m.Dir, a.Script))
	if err != nil {
		return fmt.Errorf("rule set %d: %w", a.Revision, err)
	}
	return m.NFT.Load(ctx, string(b))
}

// HeartbeatOK records that a heartbeat which started at `started` reached the API. A pending rule set loaded before
// that passes the automatic stage; with confirm=auto it is confirmed.
func (m *Manager) HeartbeatOK(started time.Time) bool {
	unlock, err := m.lock()
	if err != nil {
		return false
	}
	defer unlock()
	s, err := m.load()
	if err != nil || s.Pending == nil || s.Pending.AutoOK || started.UnixNano() <= s.Pending.AppliedNS {
		return false
	}
	s.Pending.AutoOK = true
	if s.Pending.Confirm == ConfirmAuto {
		m.promote(s, ReasonAuto)
	}
	_ = m.save(s)
	return true
}

// AckEvents drops the events up to seq after a heartbeat carrying them was accepted.
func (m *Manager) AckEvents(seq int64) {
	if seq == 0 {
		return
	}
	unlock, err := m.lock()
	if err != nil {
		return
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return
	}
	kept := s.Events[:0]
	for _, e := range s.Events {
		if e.Seq > seq {
			kept = append(kept, e)
		}
	}
	s.Events = kept
	_ = m.save(s)
}

// Guard is run by the transient systemd timer (towerhound-agent firewall guard). It rolls back the revision if it
// is still pending and the stage has not been passed.
func (m *Manager) Guard(ctx context.Context, revision int64, stage string) (string, error) {
	unlock, err := m.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return "", err
	}
	p := s.Pending
	if p == nil || p.Revision != revision {
		return "nothing to do: revision " + strconv.FormatInt(revision, 10) + " is not pending", nil
	}
	switch {
	case stage == StageAuto && !p.AutoOK:
		return "rolled back: the API was not reached", m.rollback(ctx, s, ReasonAPIUnreachable)
	case stage == StageUser:
		return "rolled back: not confirmed in the panel", m.rollback(ctx, s, ReasonNotConfirmed)
	}
	return "nothing to do: the automatic stage has passed", nil
}

// Startup restores the table when the agent starts: after a reboot only the confirmed rule set is loaded; a pending
// one whose window has not ended is loaded again (the agent was restarted).
func (m *Manager) Startup(ctx context.Context) {
	if m.Unsupported != nil && m.Unsupported(ctx) != "" {
		return
	}
	unlock, err := m.lock()
	if err != nil {
		m.log().Error("firewall state is not available", "err", err)
		return
	}
	defer unlock()
	m.autoLoaded, m.listThere = true, true // whatever an agent that was killed left behind
	if err := m.dropBlocked(ctx); err != nil {
		m.log().Error("could not remove the blocked addresses", "err", err)
	}
	s, err := m.load()
	if err != nil {
		m.log().Error("firewall state is not readable", "err", err)
		return
	}
	if by := m.disabledBy(s); by != "" {
		m.suspend(ctx, s, by)
		return
	}
	now := m.now().Unix()
	if p := s.Pending; p != nil {
		switch {
		case p.BootID != m.bootID():
			_ = m.rollback(ctx, s, ReasonReboot)
			return
		case !p.AutoOK && now >= p.AutoDeadline:
			_ = m.rollback(ctx, s, ReasonAPIUnreachable)
			return
		case p.UserDeadline > 0 && now >= p.UserDeadline:
			_ = m.rollback(ctx, s, ReasonNotConfirmed)
			return
		}
	}
	if a := s.Active(); a != nil {
		if err := m.loadApplied(ctx, a); err != nil {
			m.log().Error("could not load the firewall rule set", "revision", a.Revision, "err", err)
			m.event(s, a.Revision, EventFailed, ReasonNftError)
		} else {
			s.Fingerprint = m.fingerprint(ctx, a.Empty)
		}
		_ = m.save(s)
	}
}

// suspend removes the table while the feature is switched off; the rule sets are kept for later.
func (m *Manager) suspend(ctx context.Context, s *State, by string) {
	if err := m.dropBlocked(ctx); err != nil {
		m.log().Error("could not remove the blocked addresses", "err", err)
	}
	if s.Suspended == by {
		return
	}
	if err := m.NFT.Delete(ctx); err != nil {
		m.log().Error("could not remove the firewall table", "err", err)
		return
	}
	if s.Pending != nil {
		p := s.Pending
		s.Pending = nil
		m.removeScript(s, p.Script)
		m.event(s, p.Revision, EventRolledBack, map[string]string{ReasonLocal: ReasonLocalOff, ReasonPolicy: ReasonPolicy}[by])
	}
	s.Suspended, s.Fingerprint = by, ""
	m.event(s, 0, EventDisabled, by)
	_ = m.save(s)
}

// Tick runs the in-process checks: confirmation deadlines, expired rules and drift. The guard timer covers the
// deadlines when the agent is not running.
func (m *Manager) Tick(ctx context.Context) {
	if m.Unsupported != nil && m.Unsupported(ctx) != "" {
		return
	}
	unlock, err := m.lock()
	if err != nil {
		return
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return
	}
	if by := m.disabledBy(s); by != "" {
		m.suspend(ctx, s, by)
		return
	}
	if s.Suspended != "" {
		s.Suspended = ""
		m.event(s, 0, EventEnabled, "")
		if a := s.Active(); a != nil {
			if err := m.loadApplied(ctx, a); err == nil {
				s.Fingerprint = m.fingerprint(ctx, a.Empty)
			}
		}
		_ = m.save(s)
		return
	}
	now := m.now()
	if p := s.Pending; p != nil {
		if !p.AutoOK && now.Unix() >= p.AutoDeadline {
			_ = m.rollback(ctx, s, ReasonAPIUnreachable)
			return
		}
		if p.UserDeadline > 0 && now.Unix() >= p.UserDeadline {
			_ = m.rollback(ctx, s, ReasonNotConfirmed)
			return
		}
	}
	if m.expire(ctx, s, now) {
		return
	}
	if now.Sub(m.lastDrift) >= DriftInterval {
		m.lastDrift = now
		m.checkDrift(ctx, s)
	}
}

// expire reloads the active rule set without its expired rules; true if it did.
func (m *Manager) expire(ctx context.Context, s *State, now time.Time) bool {
	a := s.Active()
	if a == nil || a.Empty {
		return false
	}
	var spec Spec
	if json.Unmarshal(a.Spec, &spec) != nil {
		return false
	}
	expired := 0
	for _, sc := range spec.Scopes {
		for _, r := range sc.Rules {
			if r.ExpiresAt != nil && *r.ExpiresAt <= now.Unix() {
				expired++
			}
		}
	}
	if expired == 0 {
		return false
	}
	// Drop the expired rules from the stored spec, so they are counted once.
	for i := range spec.Scopes {
		kept := spec.Scopes[i].Rules[:0]
		for _, r := range spec.Scopes[i].Rules {
			if r.ExpiresAt == nil || *r.ExpiresAt > now.Unix() {
				kept = append(kept, r)
			}
		}
		spec.Scopes[i].Rules = kept
	}
	geo, gerr := m.geoLists(ctx, &spec)
	if gerr != nil {
		m.log().Warn("could not reload the rule set without expired rules", "err", gerr)
		return false
	}
	comp, err := Compile(&spec, geo, now.Unix())
	if err == nil {
		err = fsutil.WriteFileAtomic(filepath.Join(m.Dir, a.Script), []byte(comp.Script), 0o600)
	}
	if err == nil {
		err = m.NFT.Load(ctx, comp.Script)
	}
	if err != nil {
		m.log().Warn("could not reload the rule set without expired rules", "err", err)
		return false
	}
	a.Spec, _ = json.Marshal(&spec)
	a.Elements4, a.Elements6 = comp.Elements4, comp.Elements6
	s.Fingerprint = m.fingerprint(ctx, false)
	m.event(s, a.Revision, EventExpired, strconv.Itoa(expired))
	_ = m.save(s)
	return true
}

// checkDrift compares the table with the loaded rule set and loads it again if something removed or changed it.
func (m *Manager) checkDrift(ctx context.Context, s *State) {
	a := s.Active()
	want := a != nil && !a.Empty
	fp, err := m.NFT.Fingerprint(ctx)
	present := err == nil
	if err != nil && !errors.Is(err, ErrNoTable) {
		m.log().Warn("could not read the firewall table", "err", err)
		return
	}
	switch {
	case !want && present:
		// No rule set is active, but a table with our name exists: it is ours by name, remove it.
		_ = m.NFT.Delete(ctx)
		return
	case !want:
		return
	case present && (s.Fingerprint == "" || fp == s.Fingerprint):
		if s.Fingerprint == "" {
			s.Fingerprint = fp
			_ = m.save(s)
		}
		return
	}
	reason := ReasonMissing
	if present {
		reason = ReasonModified
	}
	if err := m.loadApplied(ctx, a); err != nil {
		m.log().Error("could not restore the firewall table", "reason", reason, "err", err)
		return
	}
	s.Fingerprint = m.fingerprint(ctx, false)
	s.Drift.Count++
	s.Drift.LastAt, s.Drift.LastReason = m.now().Unix(), reason
	m.event(s, a.Revision, EventDriftRepaired, reason)
	_ = m.save(s)
}

// Off removes the table and keeps it removed until On (towerhound-agent firewall off).
func (m *Manager) Off(ctx context.Context) error {
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	m.autoLoaded, m.listThere = true, true // loaded by the agent, this is another process
	s, err := m.load()
	if err != nil {
		// The tables can go all the same. The agent loads none again without a readable state.
		if gone := errors.Join(m.dropBlocked(ctx), m.NFT.Delete(ctx)); gone != nil {
			return errors.Join(err, gone)
		}
		return fmt.Errorf("the rules and the blocked addresses were removed, but the switch cannot be stored: %w", err)
	}
	s.LocalOff = true
	s.Suspended = ""
	m.suspend(ctx, s, ReasonLocal)
	if s.Suspended != ReasonLocal {
		_ = m.save(s)
		return errors.New("the table could not be removed")
	}
	if m.autoLoaded || m.listThere {
		return errors.New("the blocked addresses could not be removed")
	}
	return nil
}

// On allows the confirmed rule set again (towerhound-agent firewall on); the agent loads it on its next check.
func (m *Manager) On() error {
	unlock, err := m.lock()
	if err != nil {
		return err
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return err
	}
	s.LocalOff = false
	return m.save(s)
}

// Status returns the state for `towerhound-agent firewall status`.
func (m *Manager) Status() (*State, error) {
	unlock, err := m.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return m.load()
}

// Info builds the heartbeat firewall block and returns the highest event sequence it carries.
func (m *Manager) Info(ctx context.Context) (*api.FirewallInfo, int64) {
	info := &api.FirewallInfo{Supported: true, Events: []api.FirewallEvent{}, HostFirewalls: []api.FirewallHostStatus{}}
	if m.Unsupported != nil {
		if r := m.Unsupported(ctx); r != "" {
			info.Supported, info.Reason = false, r
			return info, 0
		}
	}
	if m.Version != nil {
		info.Version = m.Version(ctx)
	}
	if m.HostFirewalls != nil {
		for _, h := range m.HostFirewalls(ctx) {
			info.HostFirewalls = append(info.HostFirewalls, api.FirewallHostStatus{Name: h.Name, Active: h.Active})
		}
	}
	unlock, err := m.lock()
	if err != nil {
		return info, 0
	}
	defer unlock()
	s, err := m.load()
	if err != nil {
		return info, 0
	}
	info.DisabledBy = m.disabledBy(s)
	if s.Confirmed != nil {
		r := s.Confirmed.Revision
		info.ConfirmedRevision = &r
	}
	if p := s.Pending; p != nil {
		info.Pending = &api.FirewallPending{Revision: p.Revision, Confirm: p.Confirm, AppliedAt: p.AppliedAt,
			AutoDeadline: p.AutoDeadline, UserDeadline: p.UserDeadline, AutoOK: p.AutoOK}
	}
	if a := s.Active(); a != nil && info.DisabledBy == "" {
		info.Elements = api.FirewallElements{IPv4: a.Elements4, IPv6: a.Elements6}
	}
	_, ferr := m.NFT.Fingerprint(ctx)
	info.TablePresent = ferr == nil
	info.Drift = s.Drift
	info.Events = append(info.Events, s.Events...)
	var seq int64
	if n := len(s.Events); n > 0 {
		seq = s.Events[n-1].Seq
	}
	return info, seq
}

// geoLists returns the country lists the rule set uses, from the cache or the API, checked against the digests.
func (m *Manager) geoLists(ctx context.Context, spec *Spec) (GeoLists, *Error) {
	out := GeoLists{}
	for _, cc := range spec.Countries() {
		want := spec.Geo.Countries[cc].SHA256
		path := filepath.Join(m.Dir, "geo", cc+"-"+want+".txt")
		b, err := os.ReadFile(path)
		if err != nil || digest(b) != want {
			if m.FetchGeo == nil {
				return nil, fail(CodeGeoUnavailable, "country list %s is not available", cc)
			}
			b, err = m.FetchGeo(ctx, spec.Geo.Version, cc)
			if err != nil {
				return nil, fail(CodeGeoUnavailable, "country list %s could not be downloaded: %v", cc, err)
			}
			if got := digest(b); got != want {
				return nil, fail(CodeGeoUnavailable, "country list %s does not match the signed digest", cc)
			}
			if err := fsutil.WriteFileAtomic(path, b, 0o600); err != nil {
				m.log().Warn("could not cache the country list", "country", cc, "err", err)
			}
		}
		v4, v6, err := ParseRanges(b)
		if err != nil {
			return nil, fail(CodeGeoUnavailable, "country list %s: %v", cc, err)
		}
		out[cc] = GeoList{v4, v6}
	}
	return out, nil
}

// pruneGeo removes cached country lists that neither the confirmed nor the pending rule set uses.
func (m *Manager) pruneGeo(s *State) {
	keep := map[string]bool{}
	for _, a := range []*Applied{s.Confirmed, s.Active()} {
		var spec Spec
		if a == nil || json.Unmarshal(a.Spec, &spec) != nil {
			continue
		}
		for _, cc := range spec.Countries() {
			keep[cc+"-"+spec.Geo.Countries[cc].SHA256+".txt"] = true
		}
	}
	matches, _ := filepath.Glob(filepath.Join(m.Dir, "geo", "*.txt"))
	for _, f := range matches {
		if !keep[filepath.Base(f)] {
			_ = os.Remove(f)
		}
	}
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
