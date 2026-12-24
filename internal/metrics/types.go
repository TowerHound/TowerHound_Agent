// Package metrics collects server health metrics (CPU, load, memory/swap, disk + inodes, network traffic, uptime and
// systemd unit states) and the open ports with their inbound connection counts, samples them on a 15-second UTC grid
// according to the monitoring plan, spools the batches and delivers them to POST /agent/v1/metrics (protocol §5.7,
// §14, §15).
//
// Only counters, sizes and names are collected (§14.6): no process list, command line, environment, user name,
// file content, connection list, MAC address or device path. The ports section adds the host's own listening
// addresses, the name of the listening process and, per listening port, the five remote addresses with the most
// connections (§15.4). The ssh section adds the addresses of failed SSH logins, without the user names (§19).
package metrics

import (
	"encoding/json"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
	"github.com/TowerHound/TowerHound_Agent/internal/sshlog"
)

// Sample is one instant (protocol §14.2). Every section is optional: a sample carries only the items that were due
// at ObservedAt. A missing section means "not measured at this instant", not zero.
type Sample struct {
	ObservedAt    int64          `json:"observed_at"`
	UptimeSeconds *int64         `json:"uptime_seconds,omitempty"`
	CPU           *CPU           `json:"cpu,omitempty"`
	Memory        *Memory        `json:"memory,omitempty"`
	Filesystems   []Filesystem   `json:"filesystems,omitempty"`
	Network       []Interface    `json:"network,omitempty"`
	Services      *ServiceStates `json:"services,omitempty"`
	Ports         *Ports         `json:"ports,omitempty"`
	// Traffic is the access log summary since the previous traffic section (§16): sent at the traffic interval.
	Traffic *accesslog.Traffic `json:"traffic,omitempty"`
	// SSH holds the failed SSH logins since the previous ssh section (§19): sent at the ssh interval.
	SSH *sshlog.Section `json:"ssh,omitempty"`
}

// Ports is the ports section (protocol §15.2): listening sockets and the inbound TCP connections of each listening
// port. Connections lists only ports that had a connection at this instant.
type Ports struct {
	Listeners   []Listener        `json:"listeners"`
	Connections []PortConnections `json:"connections"`
	Truncated   bool              `json:"truncated"`
}

// Listener is a listening socket. Address is the canonical local address (0.0.0.0 / :: = every interface).
type Listener struct {
	Protocol string  `json:"protocol"`
	Address  string  `json:"address"`
	Port     int     `json:"port"`
	Process  *string `json:"process"`
}

// PortConnections summarises the inbound connections of one listening TCP port.
type PortConnections struct {
	Protocol   string         `json:"protocol"`
	Port       int            `json:"port"`
	Total      int            `json:"total"`
	States     map[string]int `json:"states"`
	Sources    int            `json:"sources"`
	TopSources []SourceCount  `json:"top_sources"`
}

// SourceCount is a remote address and its connection count.
type SourceCount struct {
	Address     string `json:"address"`
	Connections int    `json:"connections"`
}

// ServiceStates is the services section: a list, or JSON null when systemd is not available (state unknown).
type ServiceStates struct {
	Units []Service
}

// MarshalJSON writes null for an unknown state and a list otherwise.
func (s ServiceStates) MarshalJSON() ([]byte, error) {
	if s.Units == nil {
		return []byte("null"), nil
	}
	return json.Marshal(s.Units)
}

// UnmarshalJSON reads the list form. (A JSON null leaves the pointer nil: a rebuilt batch drops services: null,
// which the API treats the same way — the stored service states are not touched.)
func (s *ServiceStates) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &s.Units)
}

// CPU is the cpu section. Percentages are null on the first reading after start (no previous counters).
type CPU struct {
	PeriodSeconds *int64   `json:"period_seconds"`
	Cores         int      `json:"cores"`
	UsagePercent  *float64 `json:"usage_percent"`
	IowaitPercent *float64 `json:"iowait_percent"`
	StealPercent  *float64 `json:"steal_percent"`
	Load1         float64  `json:"load_1"`
	Load5         float64  `json:"load_5"`
	Load15        float64  `json:"load_15"`
}

// Memory is the memory section, in bytes.
type Memory struct {
	TotalBytes     uint64 `json:"total_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
	SwapTotalBytes uint64 `json:"swap_total_bytes"`
	SwapUsedBytes  uint64 `json:"swap_used_bytes"`
}

// Filesystem is one mount point.
type Filesystem struct {
	Mount          string  `json:"mount"`
	FSType         string  `json:"fstype"`
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	InodesTotal    *uint64 `json:"inodes_total"`
	InodesUsed     *uint64 `json:"inodes_used"`
}

// Interface is one network interface; counters are deltas over PeriodSeconds.
type Interface struct {
	Interface     string  `json:"interface"`
	PeriodSeconds *int64  `json:"period_seconds"`
	RxBytes       *uint64 `json:"rx_bytes"`
	TxBytes       *uint64 `json:"tx_bytes"`
	RxPackets     *uint64 `json:"rx_packets"`
	TxPackets     *uint64 `json:"tx_packets"`
	RxErrors      *uint64 `json:"rx_errors"`
	TxErrors      *uint64 `json:"tx_errors"`
	RxDropped     *uint64 `json:"rx_dropped"`
	TxDropped     *uint64 `json:"tx_dropped"`
}

// Service is the state of one systemd unit.
type Service struct {
	Unit        string `json:"unit"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state,omitempty"`
}

// Inventory lists everything the agent found on the host, sampled or not (protocol §14.2); the panel's watch list
// is built from it. Services is nil (JSON null) when systemd is not available.
type Inventory struct {
	Filesystems []string `json:"filesystems"`
	Interfaces  []string `json:"interfaces"`
	Services    []string `json:"services"`
	// AccessLogs lists the access logs found and their state; only while traffic is sampled (§16.1), so an empty
	// list means "none found", a missing key "not looked for".
	AccessLogs *[]accesslog.LogInfo `json:"access_logs,omitempty"`
}

// Batch is the POST /metrics body.
type Batch struct {
	V         int        `json:"v"`
	BatchID   string     `json:"batch_id"`
	CreatedAt int64      `json:"created_at"`
	Samples   []Sample   `json:"samples"`
	Inventory *Inventory `json:"inventory,omitempty"`
}
