package scanner

import (
	"encoding/json"
	"fmt"
	"time"
)

// MaxHitsPerChunk is from protocol §7.4: at most 20,000 hits per report document.
const MaxHitsPerChunk = 20000

// Document is a single document in an ingest batch (protocol §7.2).
type Document struct {
	Kind        string          `json:"kind"`
	CollectedAt int64           `json:"collected_at"`
	ScanID      string          `json:"scan_id,omitempty"`
	Chunk       *Chunk          `json:"chunk,omitempty"`
	Output      json.RawMessage `json:"output"`
}

// Chunk describes a chunked report.
type Chunk struct {
	Index int `json:"index"`
	Count int `json:"count"`
}

// Batch is the ingest body (uncompressed form).
type Batch struct {
	V         int        `json:"v"`
	BatchID   string     `json:"batch_id"`
	CreatedAt int64      `json:"created_at"`
	Documents []Document `json:"documents"`
}

// ListDocument builds a document from the list output.
func ListDocument(l *List, collectedAt time.Time) Document {
	return Document{Kind: "list", CollectedAt: collectedAt.Unix(), Output: l.Raw}
}

// ReportDocuments builds one document from the report output, or several if the hit count exceeds maxHits.
// Only hits is sliced across chunks; the header (scan_id, totals, summary) is identical in every chunk and
// hits[].index keeps its original value. A single-chunk report is byte-for-byte the scanner output.
func ReportDocuments(r *Report, collectedAt time.Time, maxHits int) ([]Document, error) {
	if maxHits <= 0 || maxHits > MaxHitsPerChunk {
		maxHits = MaxHitsPerChunk
	}
	at := collectedAt.Unix()
	if r.Hits <= maxHits {
		return []Document{{Kind: "report", CollectedAt: at, ScanID: r.ScanID, Chunk: &Chunk{0, 1}, Output: r.Raw}}, nil
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(r.Raw, &top); err != nil {
		return nil, err
	}
	var reports []map[string]json.RawMessage
	if err := json.Unmarshal(top["reports"], &reports); err != nil || len(reports) != 1 {
		return nil, fmt.Errorf("scanner: could not chunk %s", r.ScanID)
	}
	var hits []json.RawMessage
	if err := json.Unmarshal(reports[0]["hits"], &hits); err != nil {
		return nil, err
	}
	count := (len(hits) + maxHits - 1) / maxHits
	docs := make([]Document, 0, count)
	for i := 0; i < count; i++ {
		end := min((i+1)*maxHits, len(hits))
		rep := make(map[string]json.RawMessage, len(reports[0]))
		for k, v := range reports[0] {
			rep[k] = v
		}
		slice, err := json.Marshal(hits[i*maxHits : end])
		if err != nil {
			return nil, err
		}
		rep["hits"] = slice
		repArr, err := json.Marshal([]map[string]json.RawMessage{rep})
		if err != nil {
			return nil, err
		}
		t := make(map[string]json.RawMessage, len(top))
		for k, v := range top {
			t[k] = v
		}
		t["reports"] = repArr
		outRaw, err := json.Marshal(t)
		if err != nil {
			return nil, err
		}
		docs = append(docs, Document{Kind: "report", CollectedAt: at, ScanID: r.ScanID, Chunk: &Chunk{i, count}, Output: outRaw})
	}
	return docs, nil
}
