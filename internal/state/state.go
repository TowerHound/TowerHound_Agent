// Package state keeps the agent's local state (/var/lib/towerhound/state.json): delivered reports,
// the last list digest, seen command IDs (at-most-once execution, protocol §6.3) and the last heartbeat.
// A single JSON file instead of SQLite: no CGO, and every change is written atomically.
package state

import (
	"encoding/json"
	"errors"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Retention limits (protocol §6.2 step 6, §7.1).
const (
	ReportRetention  = 120 * 24 * time.Hour
	CommandRetention = 30 * 24 * time.Hour
	MaxCommands      = 10000
)

// Command is the local record of a command ID.
type Command struct {
	// Status: "started" (execution began, outcome unknown) | "finished".
	Status    string          `json:"status"`
	Result    json.RawMessage `json:"result,omitempty"` // terminal result body that was sent
	Delivered bool            `json:"delivered"`
	// Undeliverable means the API returned 404 not_found; it is not retried.
	Undeliverable bool  `json:"undeliverable,omitempty"`
	At            int64 `json:"at"`
}

// State is the content written to the file.
type State struct {
	ReportsSent       map[string]int64    `json:"reports_sent"`     // SCANID → delivery time
	PartialChunks     map[string][]int    `json:"partial_chunks"`   // delivered chunk indexes of a chunked report
	LastListSHA256    string              `json:"last_list_sha256"` // last delivered list document
	LastListSentAt    int64               `json:"last_list_sent_at"`
	Backfilled        bool                `json:"backfilled"` // initial backfill done
	LastScanCommandAt int64               `json:"last_scan_command_at"`
	ScanTargetsSHA256 string              `json:"scan_targets_sha256"` // digest last accepted by the API
	Commands          map[string]*Command `json:"commands"`
	LastHeartbeatAt   int64               `json:"last_heartbeat_at"`
	LastHeartbeatErr  string              `json:"last_heartbeat_error,omitempty"`
	LastIngestAt      int64               `json:"last_ingest_at"`
	StartedAt         int64               `json:"started_at"`
}

// Store is a state store safe for concurrent access.
type Store struct {
	path string
	mu   sync.Mutex
	s    State
}

// Open loads the file; if it does not exist it starts with empty state.
func Open(path string) (*Store, error) {
	st := &Store{path: path}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &st.s); err != nil {
			// A corrupt state file must not stop the agent: back it up and start empty (reports are resent;
			// the API is idempotent at the content level, protocol §7.3).
			_ = os.Rename(path, path+".corrupt")
			st.s = State{}
		}
	}
	st.init()
	return st, nil
}

func (st *Store) init() {
	if st.s.ReportsSent == nil {
		st.s.ReportsSent = map[string]int64{}
	}
	if st.s.PartialChunks == nil {
		st.s.PartialChunks = map[string][]int{}
	}
	if st.s.Commands == nil {
		st.s.Commands = map[string]*Command{}
	}
}

// Update modifies the state and writes it to disk.
func (st *Store) Update(fn func(*State)) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	fn(&st.s)
	b, err := json.MarshalIndent(&st.s, "", " ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(st.path, b, 0o600)
}

// View reads a copy of the state (maps are shared; do not modify them inside fn).
func (st *Store) View(fn func(State)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	fn(st.s)
}

// Prune drops expired records.
func (s *State) Prune(now time.Time) {
	for id, at := range s.ReportsSent {
		if now.Sub(time.Unix(at, 0)) > ReportRetention {
			delete(s.ReportsSent, id)
		}
	}
	for id, c := range s.Commands {
		if now.Sub(time.Unix(c.At, 0)) > CommandRetention {
			delete(s.Commands, id)
		}
	}
	if len(s.Commands) > MaxCommands {
		ids := make([]string, 0, len(s.Commands))
		for id := range s.Commands {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return s.Commands[ids[i]].At < s.Commands[ids[j]].At })
		for _, id := range ids[:len(ids)-MaxCommands] {
			delete(s.Commands, id)
		}
	}
}

// MarkChunkDelivered records delivery of a report chunk; once all chunks are delivered it moves the report
// into the "sent" set and returns true.
func (s *State) MarkChunkDelivered(scanID string, index, count int, at int64) bool {
	if count <= 1 {
		s.ReportsSent[scanID] = at
		delete(s.PartialChunks, scanID)
		return true
	}
	got := s.PartialChunks[scanID]
	for _, i := range got {
		if i == index {
			return false
		}
	}
	got = append(got, index)
	if len(got) >= count {
		s.ReportsSent[scanID] = at
		delete(s.PartialChunks, scanID)
		return true
	}
	s.PartialChunks[scanID] = got
	return false
}

// ForgetReport handles resend_reports or spool overflow: the report will be collected again.
func (s *State) ForgetReport(scanID string) {
	delete(s.ReportsSent, scanID)
	delete(s.PartialChunks, scanID)
}
