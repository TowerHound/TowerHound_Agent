package api

import (
	"encoding/json"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/ips"
	"github.com/TowerHound/TowerHound_Agent/internal/system"
)

// Intervals are loop intervals in seconds (protocol §5.2).
type Intervals struct {
	Heartbeat    int `json:"heartbeat"`
	CommandPoll  int `json:"command_poll"`
	IngestActive int `json:"ingest_active"`
	IngestIdle   int `json:"ingest_idle"`
}

// DefaultIntervals are used until the API responds.
var DefaultIntervals = Intervals{Heartbeat: 60, CommandPoll: 10, IngestActive: 30, IngestIdle: 300}

// Clamp clamps to the protocol bounds; zero/missing values fall back to defaults.
func (i Intervals) Clamp() Intervals {
	c := func(v, def, lo, hi int) int {
		if v <= 0 {
			v = def
		}
		return min(max(v, lo), hi)
	}
	d := DefaultIntervals
	return Intervals{
		Heartbeat:    c(i.Heartbeat, d.Heartbeat, 30, 600),
		CommandPoll:  c(i.CommandPoll, d.CommandPoll, 5, 300),
		IngestActive: c(i.IngestActive, d.IngestActive, 10, 300),
		IngestIdle:   c(i.IngestIdle, d.IngestIdle, 60, 3600),
	}
}

// AgentInfo is the agent block in enroll and heartbeat.
type AgentInfo struct {
	Version    string      `json:"version"`
	Channel    string      `json:"channel,omitempty"`
	StartedAt  int64       `json:"started_at,omitempty"`
	AutoUpdate bool        `json:"auto_update"`
	Update     *UpdateInfo `json:"update,omitempty"`
}

// UpdateInfo is heartbeat agent.update; LastAttempt is sent as null when there has been no attempt.
type UpdateInfo struct {
	LastAttempt *UpdateAttempt `json:"last_attempt"`
}

// UpdateAttempt follows protocol §8.4.
type UpdateAttempt struct {
	Version string  `json:"version"`
	At      int64   `json:"at"`
	Result  string  `json:"result"`
	Error   *string `json:"error"`
}

// HostInfo is the server inventory.
type HostInfo struct {
	Hostname      string `json:"hostname"`
	MachineIDHash string `json:"machine_id_hash"`
	OSID          string `json:"os_id"`
	OSVersion     string `json:"os_version"`
	Kernel        string `json:"kernel,omitempty"`
	Arch          string `json:"arch"`
	PanelType     string `json:"panel_type"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

// ScannerInfo is the scanner engine status. If available=false, the other fields are null.
type ScannerInfo struct {
	Available             bool    `json:"available"`
	Version               *string `json:"version"`
	SigVersion            *string `json:"sig_version"`
	SigUpdatedAt          *int64  `json:"sig_updated_at"`
	SchemaVersion         *string `json:"schema_version"`
	InstalledByTowerHound bool    `json:"installed_by_towerhound"`
	ActiveScans           *int    `json:"active_scans,omitempty"`
	// FileActions says that quarantine and clean take one file. Agents without it applied them to all files of a scan.
	FileActions bool `json:"file_actions"`
}

// EnrollRequest is the POST /enroll body.
type EnrollRequest struct {
	V               int         `json:"v"`
	Token           string      `json:"token"`
	PublicKey       string      `json:"public_key"`
	ReplaceExisting bool        `json:"replace_existing"`
	Agent           AgentInfo   `json:"agent"`
	Host            HostInfo    `json:"host"`
	Scanner         ScannerInfo `json:"scanner"`
}

// EnrollResponse is the 201 response.
type EnrollResponse struct {
	AgentID        string `json:"agent_id"`
	KeyFingerprint string `json:"key_fingerprint"`
	Server         struct {
		Name         string `json:"name"`
		Organization struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"organization"`
	} `json:"server"`
	Intervals  Intervals `json:"intervals"`
	ServerTime int64     `json:"server_time"`
}

// PolicyInfo is the heartbeat policy block (protocol §6.5).
type PolicyInfo struct {
	Mode           string   `json:"mode"`
	Allow          []string `json:"allow"`
	ExtraScanRoots []string `json:"extra_scan_roots"`
	SHA256         *string  `json:"sha256"`
	Error          string   `json:"error,omitempty"`
}

// ScanTarget is a discovered scan root.
type ScanTarget struct {
	Path  string `json:"path"`
	Kind  string `json:"kind"`
	Owner string `json:"owner,omitempty"`
}

// ScanTargets is heartbeat scan_targets; Items is sent only when the digest has changed.
type ScanTargets struct {
	SHA256    string       `json:"sha256"`
	Count     int          `json:"count"`
	Items     []ScanTarget `json:"items,omitempty"`
	Truncated bool         `json:"truncated,omitempty"`
}

// DiskInfo is the usage of a mount point.
type DiskInfo struct {
	Path       string `json:"path"`
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
}

// SpoolInfo describes pending ingest batches.
type SpoolInfo struct {
	PendingBatches  int   `json:"pending_batches"`
	Bytes           int64 `json:"bytes"`
	RejectedBatches int   `json:"rejected_batches"`
}

// ClockInfo is the clock skew.
type ClockInfo struct {
	OffsetSeconds int64 `json:"offset_seconds"`
}

// HeartbeatRequest is the POST /heartbeat body.
type HeartbeatRequest struct {
	V           int         `json:"v"`
	Agent       AgentInfo   `json:"agent"`
	Host        HostInfo    `json:"host"`
	Scanner     ScannerInfo `json:"scanner"`
	Policy      PolicyInfo  `json:"policy"`
	ScanTargets ScanTargets `json:"scan_targets"`
	Disk        []DiskInfo  `json:"disk"`
	Spool       SpoolInfo   `json:"spool"`
	Clock       ClockInfo   `json:"clock"`
	Metrics     MetricsInfo `json:"metrics"`
	// Firewall is the port access rule state (protocol §17.6); nil in user mode.
	Firewall *FirewallInfo `json:"firewall,omitempty"`
	// IPS is the state of the attack scoring and its new decisions (protocol §18.4).
	IPS *IPSInfo `json:"ips,omitempty"`
	// IPList is the state of the list of known bad addresses (protocol §21.4). Its presence tells the API that this agent
	// knows ip_list; nil in user mode.
	IPList *IPListInfo `json:"ip_list,omitempty"`
	// SiteBlocks is the state of the addresses blocked in the sites of a hosting account (protocol §23.3). Its presence
	// tells the API that this agent knows site_blocks; nil as root, where the firewall does this.
	SiteBlocks *SiteBlocksInfo `json:"site_blocks,omitempty"`
	// Apps is the state of the project inventory (protocol §19.2). Its presence tells the API that this agent has one.
	Apps AppsInfo `json:"apps"`
	// System is the state of the inventory of the operating system (protocol §25.2); nil in user mode, where the account has
	// no say over the packages of the server. Its presence tells the API that this agent has one.
	System *SystemInfo `json:"system,omitempty"`
	// Packages is the state of package updates (protocol §24.1). Its presence tells the API that this agent knows
	// packages_plan.
	Packages *PackagesInfo `json:"packages,omitempty"`
	// Realtime is the state of real-time protection (protocol §22.2). Its presence tells the API that this agent has it.
	Realtime *RealtimeInfo `json:"realtime,omitempty"`
}

// HeartbeatResponse is the 200 response.
type HeartbeatResponse struct {
	ServerTime int64     `json:"server_time"`
	Status     string    `json:"status"`
	Intervals  Intervals `json:"intervals"`
	LongPoll   struct {
		MaxWait int `json:"max_wait"`
	} `json:"long_poll"`
	PendingCommands int             `json:"pending_commands"`
	CommandsEnabled bool            `json:"commands_enabled"`
	SendScanTargets bool            `json:"send_scan_targets"`
	ResendReports   []string        `json:"resend_reports"`
	Update          json.RawMessage `json:"update"` // signed manifest; verification is handled by the updater
	// MetricsPlan is the monitoring plan (protocol §14.7), present only when it differs from the agent's copy.
	MetricsPlan json.RawMessage `json:"metrics_plan"`
	// Apps asks for the project inventory (protocol §19.2); without it the agent reads no project files.
	Apps *AppsPlan `json:"apps"`
	// System asks for the inventory of the operating system (protocol §25.2); without it the agent reads no packages.
	System *SystemPlan `json:"system"`
	// Realtime switches real-time protection on (protocol §22.1); without it the agent watches no files.
	Realtime *RealtimePlan `json:"realtime"`
	// IPList names the newest list of known bad addresses, while this server is to use it (protocol §21.4).
	IPList *struct {
		Version int64 `json:"version"`
	} `json:"ip_list"`
}

// IPListInfo is the heartbeat ip_list block (protocol §21.4).
type IPListInfo struct {
	PolicyVersion *string `json:"policy_version"` // version of the stored setting (null without one)
	Enabled       bool    `json:"enabled"`        // what the stored setting says
	// OffBy is why the list is not in the firewall although it is switched on, or could not be: a reason of
	// FirewallInfo.Reason or DisabledBy, api_unreachable, nft_error, no_list or expired. "" = nothing is in the way.
	OffBy    string `json:"off_by,omitempty"`
	Version  int64  `json:"version,omitempty"`   // the list this server has
	IssuedAt int64  `json:"issued_at,omitempty"` // when it was made
	Loaded   bool   `json:"loaded"`              // the firewall applies it now
	IPv4     int    `json:"ipv4"`                // blocked ranges, without the exempt addresses
	IPv6     int    `json:"ipv6"`
	// Error is why the newest list was refused: signature, format, older or too_large.
	Error string `json:"error,omitempty"`
}

// SiteBlocksInfo is the heartbeat site_blocks block (protocol §23.3).
type SiteBlocksInfo struct {
	Supported     bool    `json:"supported"`      // the account belongs to cPanel
	PolicyVersion *string `json:"policy_version"` // version of the stored setting (null without one)
	Enabled       bool    `json:"enabled"`        // what the stored setting says
	Applied       bool    `json:"applied"`        // the sites were brought in line with the stored setting
	// OffBy is why nothing is blocked although it is switched on: unsupported, policy or sites_unknown. "" = nothing is
	// in the way.
	OffBy     string `json:"off_by,omitempty"`
	Addresses int    `json:"addresses"`
	Active    int    `json:"active"`    // sites that were seen to refuse a blocked address
	Unchecked int    `json:"unchecked"` // sites with the block where that could not be checked or is true in part only
	Failed    int    `json:"failed"`    // sites without the block; while nothing is to be blocked: sites it is left in
	// Sites names the sites, those that need attention first, 100 at most.
	Sites []SiteBlocksSite `json:"sites"`
}

// SiteBlocksSite is one site; State is a state of package siteblock.
type SiteBlocksSite struct {
	Domain string `json:"domain"`
	State  string `json:"state"`
}

// PackagesInfo is the heartbeat packages block (protocol §24.1).
type PackagesInfo struct {
	Supported bool `json:"supported"`
	// Reason is why it is not: user_mode, systemd_missing, systemd_too_old or cgroup_v1.
	Reason string `json:"reason,omitempty"`
	// OffBy is policy when policy.toml does not permit it.
	OffBy    string   `json:"off_by,omitempty"`
	PHP      []string `json:"php"`                // versions a person can choose from, oldest first
	Composer string   `json:"composer,omitempty"` // version on this server
	Block    int64    `json:"block,omitempty"`    // number of the record of blocked Composer versions
}

// IPListAnswer is the 200 response of GET /firewall/ip-list (protocol §21.3).
type IPListAnswer struct {
	State string `json:"state"` // update, current, none or not_included
	KeyID string `json:"key_id"`
	List  string `json:"list"`
	Sig   string `json:"sig"`
}

// CommandEnvelope is the envelope in the GET /commands/next 200 response.
type CommandEnvelope struct {
	ID      string `json:"id"`
	KeyID   string `json:"key_id"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// CommandError is the error field of a result (protocol §6.6).
type CommandError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Packages are packages of the project that stand in the way (packages_plan only).
	Packages []string `json:"packages,omitempty"`
}

// CommandResult is the POST /commands/{id}/result body; fields are filled according to status.
// Execution fields are kept separate because exit_code is "null if the command could not be run".
type CommandResult struct {
	V          int             `json:"v"`
	Status     string          `json:"status"`
	StartedAt  int64           `json:"started_at,omitempty"`
	FinishedAt int64           `json:"finished_at,omitempty"`
	Execution  *Execution      `json:"-"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      *CommandError   `json:"error,omitempty"`
}

// Execution holds the fields shared by succeeded/failed.
type Execution struct {
	ExitCode        *int     `json:"exit_code"`
	Argv            []string `json:"argv"`
	Output          string   `json:"output,omitempty"`
	OutputTruncated bool     `json:"output_truncated"`
}

// MarshalJSON merges the Execution fields into the flat body.
func (r CommandResult) MarshalJSON() ([]byte, error) {
	type plain CommandResult
	base, err := json.Marshal(plain(r))
	if err != nil || r.Execution == nil {
		return base, err
	}
	ex, err := json.Marshal(r.Execution)
	if err != nil {
		return nil, err
	}
	// Merge the two objects: {...base} + {...ex}
	return append(append(base[:len(base)-1:len(base)-1], ','), ex[1:]...), nil
}

// IngestResponse is the 200/202 response.
type IngestResponse struct {
	BatchID    string `json:"batch_id"`
	Status     string `json:"status"`
	Documents  int    `json:"documents"`
	ReceivedAt int64  `json:"received_at"`
}

// MetricsResponse is the POST /metrics 200/202 response (protocol §5.7).
type MetricsResponse struct {
	BatchID    string `json:"batch_id"`
	Status     string `json:"status"`
	Samples    int    `json:"samples"`
	ReceivedAt int64  `json:"received_at"`
}

// MetricsInfo is the heartbeat metrics block: the sha256 of the monitoring plan the agent holds (null without one).
type MetricsInfo struct {
	PlanSHA256 *string `json:"plan_sha256"`
}

// AppsInfo is the heartbeat apps block.
type AppsInfo struct {
	Enabled bool `json:"enabled"` // false: switched off in policy.toml
}

// AppsPlan is the heartbeat response apps block.
type AppsPlan struct {
	Interval int `json:"interval"` // seconds between two snapshots
}

// SystemInfo is the heartbeat system block (protocol §25.2).
type SystemInfo struct {
	Enabled bool   `json:"enabled"`          // false: switched off in policy.toml
	Reason  string `json:"reason,omitempty"` // why this server has no inventory: package_manager, systemd_missing, systemd_too_old
}

// SystemPlan is the heartbeat response system block.
type SystemPlan struct {
	Interval int `json:"interval"` // seconds between two snapshots
}

// SystemSnapshot is the POST /system body (protocol §25.3).
type SystemSnapshot struct {
	V          int    `json:"v"`
	SnapshotID string `json:"snapshot_id"`
	ObservedAt int64  `json:"observed_at"`
	system.Snapshot
}

// RealtimePlan is the heartbeat response realtime block.
type RealtimePlan struct {
	Enabled bool `json:"enabled"`
}

// RealtimeInfo is the heartbeat realtime block (protocol §22.2).
type RealtimeInfo struct {
	Support string `json:"support"`          // full, limited or unsupported: what this server can do, also while it is off
	Enabled bool   `json:"enabled"`          // the last setting from the API
	OffBy   string `json:"off_by,omitempty"` // "policy": policy.toml keeps it off
	State   string `json:"state"`            // off, on, limited, unsupported or error
	Reason  string `json:"reason,omitempty"`
	// UserMode: the agent runs without root and watches the directories of its account one by one; Folders counts them
	// while it does.
	UserMode bool             `json:"user_mode,omitempty"`
	Folders  *RealtimeFolders `json:"folders,omitempty"`
	// Files since the protection was started last.
	Queued      int   `json:"queued"`  // waiting to be checked
	Checked     int64 `json:"checked"` // looked at by the scanner engine
	Hits        int64 `json:"hits"`
	Failed      int64 `json:"failed"`  // could not be checked
	Dropped     int64 `json:"dropped"` // left to a catch-up scan
	LastCheckAt int64 `json:"last_check_at,omitempty"`
	// CatchUp is the scan of recently changed files that makes up for missed changes.
	CatchUp *RealtimeCatchUp `json:"catch_up,omitempty"`
	// DailyScanSkipped: a file monitor of the scanner engine itself runs, which keeps its daily scan from running. The
	// agent runs a catch-up scan every day instead.
	DailyScanSkipped bool                `json:"daily_scan_skipped"`
	Unwatched        []RealtimeUnwatched `json:"unwatched,omitempty"`
	// Unrecorded are files with malware that no report has: the scanner engine cannot record their name (a line break in
	// it), or they changed before they were recorded.
	Unrecorded []string `json:"unrecorded,omitempty"`
}

// RealtimeFolders counts the directories that are watched one by one.
type RealtimeFolders struct {
	Watched int `json:"watched"`
	Limit   int `json:"limit"`    // the most the agent watches on this server
	LeftOut int `json:"left_out"` // over the limit, not counting those below them
}

// RealtimeCatchUp is the state of the catch-up scans.
type RealtimeCatchUp struct {
	Needed     bool  `json:"needed"` // waiting or running
	StartedAt  int64 `json:"started_at,omitempty"`
	FinishedAt int64 `json:"finished_at,omitempty"`
	Failed     bool  `json:"failed"`
}

// RealtimeUnwatched is a directory with sites that cannot be watched, e.g. on a network file system.
type RealtimeUnwatched struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// AppsSnapshot is the POST /apps body: one part of a snapshot of all projects (protocol §19.3).
type AppsSnapshot struct {
	V          int    `json:"v"`
	SnapshotID string `json:"snapshot_id"`
	ObservedAt int64  `json:"observed_at"`
	Last       bool   `json:"last"` // the snapshot is complete with this part
	// Incomplete: a limit was reached or a project file could not be read, so a missing project may still exist.
	Incomplete bool       `json:"incomplete"`
	Apps       []apps.App `json:"apps"`
}

// DeregisterRequest is the POST /deregister body.
type DeregisterRequest struct {
	V            int    `json:"v"`
	Reason       string `json:"reason"`
	PurgeScanner bool   `json:"purge_scanner"`
}

// FirewallInfo is the heartbeat firewall block (protocol §17.6).
type FirewallInfo struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"` // why not supported: user_mode, nft_missing, kernel_too_old, ...
	Version   string `json:"nft_version,omitempty"`
	// DisabledBy is "policy" (policy.toml [firewall] enabled = false) or "local" (towerhound-agent firewall off).
	DisabledBy        string               `json:"disabled_by,omitempty"`
	ConfirmedRevision *int64               `json:"confirmed_revision"`
	Pending           *FirewallPending     `json:"pending"`
	TablePresent      bool                 `json:"table_present"`
	Elements          FirewallElements     `json:"elements"`
	Drift             FirewallDrift        `json:"drift"`
	Events            []FirewallEvent      `json:"events"`
	HostFirewalls     []FirewallHostStatus `json:"host_firewalls"`
}

// FirewallPending is a loaded rule set that is not confirmed yet.
type FirewallPending struct {
	Revision     int64  `json:"revision"`
	Confirm      string `json:"confirm"`
	AppliedAt    int64  `json:"applied_at"`
	AutoDeadline int64  `json:"auto_deadline"`
	UserDeadline int64  `json:"user_deadline,omitempty"`
	AutoOK       bool   `json:"auto_ok"`
}

// FirewallElements counts the interval set elements of the active rule set.
type FirewallElements struct {
	IPv4 int `json:"ipv4"`
	IPv6 int `json:"ipv6"`
}

// FirewallDrift counts repairs after the table was removed or changed by something else.
type FirewallDrift struct {
	Count      int    `json:"count"`
	LastAt     int64  `json:"last_at,omitempty"`
	LastReason string `json:"last_reason,omitempty"`
}

// FirewallEvent is a state change since the last delivered heartbeat (applied, confirmed, rolled_back,
// superseded, failed, drift_repaired, expired, disabled, enabled).
type FirewallEvent struct {
	Seq      int64  `json:"seq"`
	Revision int64  `json:"revision,omitempty"`
	Event    string `json:"event"`
	Reason   string `json:"reason,omitempty"`
	At       int64  `json:"at"`
}

// FirewallHostStatus is a firewall found on the host.
type FirewallHostStatus struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

// IPSInfo is the heartbeat ips block (protocol §18.4). Its presence tells the API that this agent knows ips_policy.
type IPSInfo struct {
	Mode          string  `json:"mode"`           // what runs now: off | observe | block
	PolicyVersion *string `json:"policy_version"` // version of the stored policy (null without one)
	// DisabledBy says why the stored policy does not run: policy (policy.toml [ips]), traffic_policy (policy.toml
	// [metrics] or [traffic]), sources_policy ([traffic] sources = false) or traffic_off (the monitoring plan).
	DisabledBy string         `json:"disabled_by,omitempty"`
	Tracked    int            `json:"tracked"`
	Active     int            `json:"active"`
	Dropped    int64          `json:"dropped"`
	Decisions  []ips.Decision `json:"decisions"`
	// Blocking tells the API that this agent knows the block mode (§18.7).
	Blocking IPSBlocking `json:"blocking"`
}

// IPSBlocking says whether addresses can be blocked on this server; it is sent in every mode.
type IPSBlocking struct {
	// OffBy is why nobody can be blocked now: a reason of FirewallInfo.Reason or DisabledBy, web_ports (something else
	// than a web server answers on 80 and 443), api_unreachable or nft_error. "" = nothing is in the way.
	OffBy     string `json:"off_by,omitempty"`
	Listed    int    `json:"listed"`               // addresses the firewall blocks now
	BreakerAt int64  `json:"breaker_at,omitempty"` // when the circuit breaker opened
}
