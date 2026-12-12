// Package spool keeps ingest batches awaiting delivery on disk (protocol §7.6).
// A batch is written in compressed form and the same bytes are sent on retry, so the same
// batch_id always carries the same body digest (§7.3 idempotency).
package spool

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// Limits.
const (
	DefaultLimit      = 50 << 20 // 50 MiB
	RejectedRetention = 7 * 24 * time.Hour
)

// ReportChunk is a report chunk within a batch.
type ReportChunk struct {
	ScanID string `json:"scan_id"`
	Index  int    `json:"index"`
	Count  int    `json:"count"`
}

// Meta is a small record stored next to the batch, used to update local state on delivery.
type Meta struct {
	BatchID     string        `json:"batch_id"`
	CreatedAt   int64         `json:"created_at"`
	ListSHA256  string        `json:"list_sha256,omitempty"` // set if the batch contains a list document
	Reports     []ReportChunk `json:"reports,omitempty"`
	Documents   int           `json:"documents"`
	HashRetries int           `json:"hash_retries,omitempty"`
}

// Entry is a pending batch.
type Entry struct {
	Meta Meta
	Size int64
}

// Spool is a directory-based queue: <batch_id>.json.gz + <batch_id>.meta.json, with rejected batches in rejected/.
type Spool struct {
	Dir   string
	Limit int64
}

// New creates the directory.
func New(dir string) (*Spool, error) {
	if err := os.MkdirAll(filepath.Join(dir, "rejected"), 0o700); err != nil {
		return nil, err
	}
	return &Spool{Dir: dir, Limit: DefaultLimit}, nil
}

func (s *Spool) gz(id string) string   { return filepath.Join(s.Dir, id+".json.gz") }
func (s *Spool) meta(id string) string { return filepath.Join(s.Dir, id+".meta.json") }

// Put writes the batch (0600). Body first, then meta: a body without meta does not show up in Pending.
func (s *Spool) Put(gz []byte, m Meta) error {
	if !ulid.Valid(m.BatchID) {
		return errors.New("spool: invalid batch_id")
	}
	if err := fsutil.WriteFileAtomic(s.gz(m.BatchID), gz, 0o600); err != nil {
		return err
	}
	b, _ := json.Marshal(m)
	return fsutil.WriteFileAtomic(s.meta(m.BatchID), b, 0o600)
}

// Pending returns pending batches in send order (batch_id = time).
func (s *Spool) Pending() ([]Entry, error) {
	des, err := os.ReadDir(s.Dir)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		id, ok := strings.CutSuffix(de.Name(), ".meta.json")
		if !ok || !ulid.Valid(id) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.Dir, de.Name()))
		if err != nil {
			continue
		}
		var m Meta
		if json.Unmarshal(b, &m) != nil || m.BatchID != id {
			continue
		}
		st, err := os.Stat(s.gz(id))
		if err != nil {
			continue
		}
		out = append(out, Entry{Meta: m, Size: st.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta.BatchID < out[j].Meta.BatchID })
	return out, nil
}

// Read reads the batch body.
func (s *Spool) Read(id string) ([]byte, error) { return os.ReadFile(s.gz(id)) }

// SaveMeta updates the meta (e.g. hash_retries).
func (s *Spool) SaveMeta(m Meta) error {
	b, _ := json.Marshal(m)
	return fsutil.WriteFileAtomic(s.meta(m.BatchID), b, 0o600)
}

// Delete removes a delivered batch.
func (s *Spool) Delete(id string) error {
	err1 := os.Remove(s.gz(id))
	err2 := os.Remove(s.meta(id))
	if err1 != nil && !errors.Is(err1, os.ErrNotExist) {
		return err1
	}
	if err2 != nil && !errors.Is(err2, os.ErrNotExist) {
		return err2
	}
	return fsutil.SyncDir(s.Dir)
}

// Reject moves a batch that will not be retried to rejected/ (kept for 7 days).
func (s *Spool) Reject(id string) error {
	rd := filepath.Join(s.Dir, "rejected")
	for _, p := range []string{s.gz(id), s.meta(id)} {
		if err := os.Rename(p, filepath.Join(rd, filepath.Base(p))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Stats returns the heartbeat spool block.
func (s *Spool) Stats() api.SpoolInfo {
	var info api.SpoolInfo
	if es, err := s.Pending(); err == nil {
		info.PendingBatches = len(es)
		for _, e := range es {
			info.Bytes += e.Size
		}
	}
	if des, err := os.ReadDir(filepath.Join(s.Dir, "rejected")); err == nil {
		for _, de := range des {
			if strings.HasSuffix(de.Name(), ".json.gz") {
				info.RejectedBatches++
			}
		}
	}
	return info
}

// Enforce applies the size limit: batches containing old lists are dropped first, then the oldest report batches.
// Metas of dropped batches are returned; the caller does not add their reports to the "delivered" set (they are collected again).
func (s *Spool) Enforce() (dropped []Meta, err error) {
	es, err := s.Pending()
	if err != nil {
		return nil, err
	}
	var total int64
	for _, e := range es {
		total += e.Size
	}
	if total <= s.Limit {
		return nil, nil
	}
	// Drop order: batches with lists (oldest first), then the rest (oldest first).
	order := make([]Entry, 0, len(es))
	for _, e := range es {
		if e.Meta.ListSHA256 != "" {
			order = append(order, e)
		}
	}
	for _, e := range es {
		if e.Meta.ListSHA256 == "" {
			order = append(order, e)
		}
	}
	for _, e := range order {
		if total <= s.Limit {
			break
		}
		if err := s.Delete(e.Meta.BatchID); err != nil {
			return dropped, err
		}
		total -= e.Size
		dropped = append(dropped, e.Meta)
	}
	return dropped, nil
}

// PruneRejected removes rejected batches older than 7 days.
func (s *Spool) PruneRejected(now time.Time) {
	rd := filepath.Join(s.Dir, "rejected")
	des, err := os.ReadDir(rd)
	if err != nil {
		return
	}
	for _, de := range des {
		if fi, err := de.Info(); err == nil && now.Sub(fi.ModTime()) > RejectedRetention {
			os.Remove(filepath.Join(rd, de.Name()))
		}
	}
}

// InFlight returns the report SCANIDs in pending batches (the collector does not re-read them).
func (s *Spool) InFlight() map[string]bool {
	out := map[string]bool{}
	es, _ := s.Pending()
	for _, e := range es {
		for _, r := range e.Meta.Reports {
			out[r.ScanID] = true
		}
	}
	return out
}
