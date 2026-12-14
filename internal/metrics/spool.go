package metrics

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// Batch and spool limits (protocol §1, §14.3).
const (
	MaxSamples      = 360
	MaxCompressed   = 2 << 20
	MaxUncompressed = 8 << 20
	SpoolLimit      = 10 << 20
	SpoolMaxAge     = 24 * time.Hour
)

// Sender performs POST /metrics with an already gzipped body (provided by api.Client).
type Sender interface {
	Metrics(ctx context.Context, gz []byte) (*api.MetricsResponse, error)
}

// ErrStop means delivery stopped for this round because the batch order changed (a batch was split or rebuilt).
var ErrStop = errors.New("metrics: delivery stopped")

// Meta is stored next to a batch.
type Meta struct {
	BatchID     string `json:"batch_id"`
	Oldest      int64  `json:"oldest_observed_at"`
	Samples     int    `json:"samples"`
	HashRetries int    `json:"hash_retries,omitempty"`
}

// Entry is a pending batch.
type Entry struct {
	Meta Meta
	Size int64
}

// Spool keeps metric batches awaiting delivery: <batch_id>.json.gz (0600) + <batch_id>.meta.json. A batch is
// written once and the same bytes are sent on every retry, so a batch_id always carries the same body digest.
type Spool struct {
	Dir    string
	Limit  int64
	MaxAge time.Duration
	Log    *slog.Logger
	// MaxCompressed overrides the compressed batch limit (tests).
	MaxCompressed int
}

// NewSpool creates the directory.
func NewSpool(dir string, log *slog.Logger) (*Spool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Spool{Dir: dir, Limit: SpoolLimit, MaxAge: SpoolMaxAge, Log: log}, nil
}

func (s *Spool) gz(id string) string   { return filepath.Join(s.Dir, id+".json.gz") }
func (s *Spool) meta(id string) string { return filepath.Join(s.Dir, id+".meta.json") }

func (s *Spool) maxCompressed() int {
	if s.MaxCompressed > 0 {
		return s.MaxCompressed
	}
	return MaxCompressed
}

// Encode serializes a batch (no HTML escaping) and gzips it; it also returns the uncompressed size.
func Encode(b Batch) ([]byte, int, error) {
	var js bytes.Buffer
	enc := json.NewEncoder(&js)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(b); err != nil {
		return nil, 0, err
	}
	body := bytes.TrimRight(js.Bytes(), "\n")
	var gz bytes.Buffer
	w, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if _, err := w.Write(body); err != nil {
		return nil, 0, err
	}
	if err := w.Close(); err != nil {
		return nil, 0, err
	}
	return gz.Bytes(), len(body), nil
}

// Decode reads a spooled batch.
func Decode(gz []byte) (*Batch, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	var b Batch
	if err := json.NewDecoder(zr).Decode(&b); err != nil {
		return nil, err
	}
	return &b, nil
}

// Write turns samples into one or more batches (each within the sample and size limits) and spools them.
// Samples are sent in observed_at order; every batch carries the inventory.
func (s *Spool) Write(samples []Sample, inv *Inventory, now time.Time) (int, error) {
	if len(samples) == 0 {
		return 0, nil
	}
	sorted := append([]Sample(nil), samples...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ObservedAt < sorted[j].ObservedAt })
	n := 0
	for len(sorted) > 0 {
		k := min(len(sorted), MaxSamples)
		w, err := s.write(sorted[:k], inv, now)
		n += w
		if err != nil {
			return n, err
		}
		sorted = sorted[k:]
	}
	return n, nil
}

func (s *Spool) write(samples []Sample, inv *Inventory, now time.Time) (int, error) {
	b := Batch{V: 1, BatchID: ulid.New(now), CreatedAt: now.Unix(), Samples: samples, Inventory: inv}
	gz, raw, err := Encode(b)
	if err != nil {
		return 0, err
	}
	if len(gz) > s.maxCompressed() || raw > MaxUncompressed {
		if len(samples) < 2 {
			return 0, fmt.Errorf("a single sample is %d bytes compressed (limit %d)", len(gz), s.maxCompressed())
		}
		h := len(samples) / 2
		n1, err := s.write(samples[:h], inv, now)
		if err != nil {
			return n1, err
		}
		n2, err := s.write(samples[h:], inv, now)
		return n1 + n2, err
	}
	m := Meta{BatchID: b.BatchID, Oldest: samples[0].ObservedAt, Samples: len(samples)}
	for _, x := range samples {
		m.Oldest = min(m.Oldest, x.ObservedAt)
	}
	if err := fsutil.WriteFileAtomic(s.gz(m.BatchID), gz, 0o600); err != nil {
		return 0, err
	}
	mb, _ := json.Marshal(m)
	return 1, fsutil.WriteFileAtomic(s.meta(m.BatchID), mb, 0o600)
}

// Pending returns the batches in send order (batch_id = time).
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

// Delete removes a batch.
func (s *Spool) Delete(id string) error {
	err1 := os.Remove(s.gz(id))
	err2 := os.Remove(s.meta(id))
	for _, err := range []error{err1, err2} {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return fsutil.SyncDir(s.Dir)
}

// Stats returns the number of pending batches and their size.
func (s *Spool) Stats() (batches int, size int64) {
	es, _ := s.Pending()
	for _, e := range es {
		size += e.Size
	}
	return len(es), size
}

// Enforce drops batches holding a sample older than MaxAge (the API ignores samples older than 48 hours anyway),
// then the oldest batches until the spool fits Limit. It returns the number of dropped batches.
func (s *Spool) Enforce(now time.Time) int {
	es, err := s.Pending()
	if err != nil {
		return 0
	}
	dropped := 0
	var keep []Entry
	var total int64
	for _, e := range es {
		if now.Unix()-e.Meta.Oldest > int64(s.MaxAge/time.Second) {
			if s.Delete(e.Meta.BatchID) == nil {
				dropped++
			}
			continue
		}
		keep = append(keep, e)
		total += e.Size
	}
	for _, e := range keep {
		if total <= s.Limit {
			break
		}
		if s.Delete(e.Meta.BatchID) == nil {
			dropped++
			total -= e.Size
		}
	}
	return dropped
}

// Flush sends the pending batches in batch_id order. 2xx deletes the batch. A batch the API refuses for good
// (422 and other format errors) is deleted and its field errors are logged; 413 splits it in two with new batch_ids;
// 409 rebuilds it with a new batch_id. A network or transient API error stops the round and is returned so the
// caller backs off (agent_revoked included, which the caller handles).
func (s *Spool) Flush(ctx context.Context, snd Sender, now func() time.Time) (sent int, err error) {
	es, err := s.Pending()
	if err != nil {
		return 0, err
	}
	for _, e := range es {
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		gz, err := os.ReadFile(s.gz(e.Meta.BatchID))
		if err != nil {
			s.Log.Warn("unreadable metrics batch dropped", "batch_id", e.Meta.BatchID, "err", err)
			_ = s.Delete(e.Meta.BatchID)
			continue
		}
		resp, err := snd.Metrics(ctx, gz)
		if err == nil {
			if derr := s.Delete(e.Meta.BatchID); derr != nil {
				return sent, derr
			}
			s.Log.Debug("metrics delivered", "batch_id", e.Meta.BatchID, "status", resp.Status, "samples", e.Meta.Samples)
			sent++
			continue
		}
		apiErr, ok := api.AsError(err)
		if !ok {
			return sent, err // network error
		}
		switch apiErr.Code {
		case api.CodeValidationFailed, api.CodeInvalidJSON, api.CodeUnsupportedEncoding, api.CodeUnsupportedMediaType:
			s.Log.Error("metrics batch rejected by the API; dropped", "batch_id", e.Meta.BatchID, "code", apiErr.Code, "fields", apiErr.Fields)
			_ = s.Delete(e.Meta.BatchID)
		case api.CodeContentHashMismatch:
			if e.Meta.HashRetries >= 1 {
				s.Log.Error("metrics batch body hash mismatched again; dropped", "batch_id", e.Meta.BatchID)
				_ = s.Delete(e.Meta.BatchID)
				continue
			}
			e.Meta.HashRetries++
			mb, _ := json.Marshal(e.Meta)
			_ = fsutil.WriteFileAtomic(s.meta(e.Meta.BatchID), mb, 0o600)
			return sent, err
		case api.CodePayloadTooLarge, api.CodeBatchConflict:
			if rerr := s.repack(e.Meta, gz, apiErr.Code == api.CodePayloadTooLarge, now()); rerr != nil {
				s.Log.Error("cannot repack metrics batch; dropped", "batch_id", e.Meta.BatchID, "code", apiErr.Code, "err", rerr)
				_ = s.Delete(e.Meta.BatchID)
			}
			return sent, ErrStop
		default:
			return sent, err
		}
	}
	return sent, nil
}

// repack rewrites a batch with new batch_ids: in two halves for 413, whole for 409.
func (s *Spool) repack(m Meta, gz []byte, split bool, now time.Time) error {
	b, err := Decode(gz)
	if err != nil {
		return err
	}
	groups := [][]Sample{b.Samples}
	if split {
		if len(b.Samples) < 2 {
			return errors.New("a single-sample batch cannot be split")
		}
		h := len(b.Samples) / 2
		groups = [][]Sample{b.Samples[:h], b.Samples[h:]}
	}
	for _, g := range groups {
		if _, err := s.write(g, b.Inventory, now); err != nil {
			return err
		}
	}
	return s.Delete(m.BatchID)
}
