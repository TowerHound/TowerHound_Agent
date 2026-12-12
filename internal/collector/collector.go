// Package collector gathers scanner output, turns it into ingest batches, writes them to the spool and
// sends them to the API (protocol §7). Collection and delivery are decoupled: collection continues while
// the network is down, and batches wait in the spool.
package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/spool"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// Limits from protocol §7.1-7.4.
const (
	MaxDocuments      = 100
	MaxCompressed     = 5 << 20
	MaxUncompressed   = 64 << 20
	ListResendAfter   = time.Hour
	BackfillWindow    = 90 * 24 * time.Hour
	BackfillMaxReport = 500
)

// Ingester performs the API ingest call (provided by api.Client).
type Ingester interface {
	Ingest(ctx context.Context, gz []byte) (*api.IngestResponse, error)
}

// Collector is the collector.
type Collector struct {
	Runner scanner.Runner
	Spool  *spool.Spool
	State  *state.Store
	Log    *slog.Logger
	Now    func() time.Time
	// Limits that tests can lower (0 means the protocol value).
	MaxCompressed int
	MaxHits       int
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Collector) maxCompressed() int {
	if c.MaxCompressed > 0 {
		return c.MaxCompressed
	}
	return MaxCompressed
}

// Result summarizes a single collection round.
type Result struct {
	List    *scanner.List
	Batches int
	Reports int
	Active  bool
}

// Collect reads the list and, when needed, writes the list document and undelivered reports into batches.
func (c *Collector) Collect(ctx context.Context) (*Result, error) {
	l, err := scanner.ReadList(ctx, c.Runner)
	if err != nil {
		return nil, err
	}
	now := c.now()
	res := &Result{List: l, Active: len(l.Active) > 0}
	listSHA := sha256Hex(l.Raw)

	var st state.State
	c.State.View(func(s state.State) { st = s })
	inflight := c.Spool.InFlight()
	pendingList := false
	if es, err := c.Spool.Pending(); err == nil {
		for _, e := range es {
			if e.Meta.ListSHA256 == listSHA {
				pendingList = true
			}
		}
	}

	var docs []scanner.Document
	var meta spool.Meta
	if !pendingList && (listSHA != st.LastListSHA256 || now.Sub(time.Unix(st.LastListSentAt, 0)) >= ListResendAfter) {
		docs = append(docs, scanner.ListDocument(l, now))
		meta.ListSHA256 = listSHA
	}

	// Report candidates: completed scans that are neither delivered nor waiting in the spool, newest first.
	cands := make([]scanner.ScanSummary, 0, len(l.Reports))
	for _, r := range l.Reports {
		if _, sent := st.ReportsSent[r.ScanID]; sent || inflight[r.ScanID] {
			continue
		}
		if !st.Backfilled && r.CompletedEpoch > 0 && now.Sub(time.Unix(r.CompletedEpoch, 0)) > BackfillWindow {
			continue
		}
		cands = append(cands, r)
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].CompletedEpoch > cands[j].CompletedEpoch })
	if !st.Backfilled && len(cands) > BackfillMaxReport {
		cands = cands[:BackfillMaxReport]
	}

	flush := func() error {
		if len(docs) == 0 {
			return nil
		}
		n, err := c.writeBatches(docs, meta, now)
		res.Batches += n
		docs, meta = nil, spool.Meta{}
		return err
	}
	for _, cand := range cands {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		r, err := scanner.ReadReport(ctx, c.Runner, cand.ScanID)
		if err != nil {
			// A single unreadable report does not stop the round; it is retried in the next round.
			c.Log.Warn("could not read report", "scan_id", cand.ScanID, "err", err)
			continue
		}
		rdocs, err := c.reportDocuments(r, now)
		if err != nil {
			c.Log.Error("could not convert report to document", "scan_id", cand.ScanID, "err", err)
			continue
		}
		for _, d := range rdocs {
			if len(docs) >= MaxDocuments {
				if err := flush(); err != nil {
					return res, err
				}
			}
			docs = append(docs, d)
			meta.Reports = append(meta.Reports, spool.ReportChunk{ScanID: d.ScanID, Index: d.Chunk.Index, Count: d.Chunk.Count})
		}
		res.Reports++
	}
	if err := flush(); err != nil {
		return res, err
	}
	if !st.Backfilled {
		_ = c.State.Update(func(s *state.State) { s.Backfilled = true })
	}
	if dropped, err := c.Spool.Enforce(); err != nil {
		c.Log.Warn("could not enforce spool limit", "err", err)
	} else if len(dropped) > 0 {
		c.Log.Warn("spool exceeded the 50 MiB limit; old batches were dropped, reports will be collected again", "batches", len(dropped))
	}
	return res, nil
}

// reportDocuments splits the report until every chunk stays under the limit when compressed.
func (c *Collector) reportDocuments(r *scanner.Report, now time.Time) ([]scanner.Document, error) {
	maxHits := c.MaxHits
	if maxHits <= 0 {
		maxHits = scanner.MaxHitsPerChunk
	}
	for {
		docs, err := scanner.ReportDocuments(r, now, maxHits)
		if err != nil {
			return nil, err
		}
		fits := true
		for _, d := range docs {
			gz, raw, err := encode(scanner.Batch{V: 1, BatchID: ulid.New(now), CreatedAt: now.Unix(), Documents: []scanner.Document{d}})
			if err != nil {
				return nil, err
			}
			if len(gz) > c.maxCompressed() || raw > MaxUncompressed {
				fits = false
				break
			}
		}
		if fits {
			return docs, nil
		}
		if maxHits <= 1 {
			return nil, fmt.Errorf("even a single hit exceeds the batch limit")
		}
		maxHits = (maxHits + 1) / 2
	}
}

// writeBatches splits documents into batches that fit the limits and writes them to the spool.
func (c *Collector) writeBatches(docs []scanner.Document, meta spool.Meta, now time.Time) (int, error) {
	b := scanner.Batch{V: 1, BatchID: ulid.New(now), CreatedAt: now.Unix(), Documents: docs}
	gz, raw, err := encode(b)
	if err != nil {
		return 0, err
	}
	if (len(gz) > c.maxCompressed() || raw > MaxUncompressed) && len(docs) > 1 {
		half := len(docs) / 2
		m1, m2 := splitMeta(docs[:half], meta), splitMeta(docs[half:], meta)
		n1, err := c.writeBatches(docs[:half], m1, now)
		if err != nil {
			return n1, err
		}
		n2, err := c.writeBatches(docs[half:], m2, now)
		return n1 + n2, err
	}
	if len(gz) > c.maxCompressed() {
		return 0, fmt.Errorf("single-document batch is %d bytes (limit %d)", len(gz), c.maxCompressed())
	}
	meta.BatchID, meta.CreatedAt, meta.Documents = b.BatchID, b.CreatedAt, len(docs)
	return 1, c.Spool.Put(gz, meta)
}

// splitMeta builds the meta that belongs to a subset of documents.
func splitMeta(docs []scanner.Document, all spool.Meta) spool.Meta {
	var m spool.Meta
	for _, d := range docs {
		if d.Kind == "list" {
			m.ListSHA256 = all.ListSHA256
		} else {
			m.Reports = append(m.Reports, spool.ReportChunk{ScanID: d.ScanID, Index: d.Chunk.Index, Count: d.Chunk.Count})
		}
	}
	return m
}

// encode serializes the batch as JSON (without HTML escaping) and gzips it; it also returns the uncompressed size.
func encode(b scanner.Batch) ([]byte, int, error) {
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

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ErrStop signals that delivery must stop for this round (network/transient error); the caller backs off.
var ErrStop = errors.New("collector: delivery stopped")

// Flush sends pending batches in batch_id order. A batch that gets a permanent error is moved to rejected/;
// on a transient error it stops and returns the error (including agent_revoked, which the caller handles).
func (c *Collector) Flush(ctx context.Context, ing Ingester) (sent int, err error) {
	es, err := c.Spool.Pending()
	if err != nil {
		return 0, err
	}
	for _, e := range es {
		if err := ctx.Err(); err != nil {
			return sent, err
		}
		gz, err := c.Spool.Read(e.Meta.BatchID)
		if err != nil {
			return sent, err
		}
		resp, err := ing.Ingest(ctx, gz)
		if err == nil {
			c.delivered(e.Meta)
			if derr := c.Spool.Delete(e.Meta.BatchID); derr != nil {
				return sent, derr
			}
			c.Log.Info("ingest delivered", "batch_id", e.Meta.BatchID, "status", resp.Status, "documents", resp.Documents)
			sent++
			continue
		}
		apiErr, ok := api.AsError(err)
		if !ok {
			return sent, err // network error
		}
		switch apiErr.Code {
		case api.CodeInvalidJSON, api.CodeValidationFailed, api.CodeUnsupportedScannerSchema,
			api.CodeUnsupportedEncoding, api.CodeUnsupportedMediaType:
			c.Log.Error("batch rejected by the API; moved to rejected/", "batch_id", e.Meta.BatchID, "code", apiErr.Code, "fields", apiErr.Fields)
			_ = c.Spool.Reject(e.Meta.BatchID)
			c.forget(e.Meta)
		case api.CodeContentHashMismatch:
			if e.Meta.HashRetries >= 1 {
				c.Log.Error("body hash mismatched again; batch moved to rejected/", "batch_id", e.Meta.BatchID)
				_ = c.Spool.Reject(e.Meta.BatchID)
				c.forget(e.Meta)
			} else {
				e.Meta.HashRetries++
				_ = c.Spool.SaveMeta(e.Meta)
				return sent, err
			}
		case api.CodeBatchConflict, api.CodePayloadTooLarge:
			// batch_conflict: rebuild with a new batch_id. 413: split in two (§7.4).
			if rerr := c.repack(e.Meta, gz, apiErr.Code == api.CodePayloadTooLarge); rerr != nil {
				c.Log.Error("could not repack batch; moved to rejected/", "batch_id", e.Meta.BatchID, "err", rerr)
				_ = c.Spool.Reject(e.Meta.BatchID)
				c.forget(e.Meta)
			}
			return sent, ErrStop // order changed; continue in the next round
		default:
			return sent, err
		}
	}
	return sent, nil
}

func (c *Collector) delivered(m spool.Meta) {
	at := c.now().Unix()
	_ = c.State.Update(func(s *state.State) {
		if m.ListSHA256 != "" {
			s.LastListSHA256, s.LastListSentAt = m.ListSHA256, at
		}
		for _, r := range m.Reports {
			s.MarkChunkDelivered(r.ScanID, r.Index, r.Count, at)
		}
		s.LastIngestAt = at
	})
}

// forget clears the partial chunk records of reports in a rejected/dropped batch (they are collected again later).
func (c *Collector) forget(m spool.Meta) {
	_ = c.State.Update(func(s *state.State) {
		for _, r := range m.Reports {
			delete(s.PartialChunks, r.ScanID)
		}
	})
}

// repack decodes the batch and rewrites it with new batch_ids (in two halves if split is set).
func (c *Collector) repack(m spool.Meta, gz []byte, split bool) error {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return err
	}
	var b scanner.Batch
	if err := json.NewDecoder(zr).Decode(&b); err != nil {
		return err
	}
	now := c.now()
	groups := [][]scanner.Document{b.Documents}
	if split {
		if len(b.Documents) < 2 {
			return errors.New("413: a single-document batch cannot be split")
		}
		h := len(b.Documents) / 2
		groups = [][]scanner.Document{b.Documents[:h], b.Documents[h:]}
	}
	for _, g := range groups {
		if _, err := c.writeBatches(g, splitMeta(g, m), now); err != nil {
			return err
		}
	}
	return c.Spool.Delete(m.BatchID)
}
