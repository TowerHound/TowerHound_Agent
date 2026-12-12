package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/spool"
	"github.com/TowerHound/TowerHound_Agent/internal/state"
)

// fixtureRunner returns internal/scanner/testdata output instead of running the scanner engine; listFile can be changed.
type fixtureRunner struct {
	listFile string
	calls    []string
}

func (f *fixtureRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if len(args) != 2 || args[0] != "--json-report" {
		return nil, fmt.Errorf("unexpected argv %v", args)
	}
	name := f.listFile
	if args[1] != "list" {
		name = "report-" + args[1] + ".json"
	}
	return os.ReadFile(filepath.Join("..", "scanner", "testdata", name))
}

type recorder struct {
	batches []scanner.Batch
	fail    []error // errors returned in order
}

func (r *recorder) Ingest(_ context.Context, gz []byte) (*api.IngestResponse, error) {
	if len(r.fail) > 0 {
		err := r.fail[0]
		r.fail = r.fail[1:]
		if err != nil {
			return nil, err
		}
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(zr)
	var b scanner.Batch
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, err
	}
	r.batches = append(r.batches, b)
	return &api.IngestResponse{BatchID: b.BatchID, Status: "accepted", Documents: len(b.Documents)}, nil
}

var fixtureNow = time.Unix(1796503000, 0) // ~10 min after the fixtures

func newCollector(t *testing.T, list string) (*Collector, *fixtureRunner) {
	t.Helper()
	dir := t.TempDir()
	sp, err := spool.New(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := state.Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := &fixtureRunner{listFile: list}
	return &Collector{Runner: r, Spool: sp, State: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return fixtureNow }}, r
}

func TestCollectFlushAndDedupe(t *testing.T) {
	c, runner := newCollector(t, "list.json")
	res, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Batches != 1 || res.Reports != 5 {
		t.Fatalf("%+v", res)
	}
	rec := &recorder{}
	if n, err := c.Flush(context.Background(), rec); err != nil || n != 1 {
		t.Fatalf("flush %d %v", n, err)
	}
	b := rec.batches[0]
	if b.V != 1 || len(b.Documents) != 6 || b.Documents[0].Kind != "list" {
		t.Fatalf("batch: v=%d documents=%d", b.V, len(b.Documents))
	}
	// Reports newest first (completed_epoch descending).
	var prev int64 = 1 << 62
	for _, d := range b.Documents[1:] {
		var v struct {
			Reports []struct {
				CompletedEpoch int64 `json:"completed_epoch"`
			} `json:"reports"`
		}
		json.Unmarshal(d.Output, &v)
		if v.Reports[0].CompletedEpoch > prev || d.Chunk == nil || d.Chunk.Count != 1 {
			t.Fatalf("wrong report order/chunk: %s", d.ScanID)
		}
		prev = v.Reports[0].CompletedEpoch
	}
	// Second round: same list, reports delivered, so no batch and no report queries to the scanner engine.
	runner.calls = nil
	res, _ = c.Collect(context.Background())
	if res.Batches != 0 || len(runner.calls) != 1 {
		t.Fatalf("resend: %+v calls %v", res, runner.calls)
	}
	// When the list changes (active scan) only the list document is sent.
	runner.listFile = "list-active.json"
	res, _ = c.Collect(context.Background())
	if res.Batches != 1 || res.Reports != 0 || !res.Active {
		t.Fatalf("%+v", res)
	}
	c.Flush(context.Background(), rec)
	if last := rec.batches[len(rec.batches)-1]; len(last.Documents) != 1 || last.Documents[0].Kind != "list" {
		t.Fatalf("%+v", last)
	}
	// An unchanged list is resent after 60 min.
	c.Now = func() time.Time { return fixtureNow.Add(61 * time.Minute) }
	if res, _ := c.Collect(context.Background()); res.Batches != 1 {
		t.Fatal("list was not resent after 60 min")
	}
}

func TestSpoolSurvivesNetworkErrorAndKeepsBytes(t *testing.T) {
	c, _ := newCollector(t, "list.json")
	c.Collect(context.Background())
	es, _ := c.Spool.Pending()
	before, _ := c.Spool.Read(es[0].Meta.BatchID)
	rec := &recorder{fail: []error{fmt.Errorf("dial tcp: connection refused")}}
	if _, err := c.Flush(context.Background(), rec); err == nil {
		t.Fatal("expected a network error")
	}
	// Retries use the same batch_id and the same bytes (protocol §7.3).
	after, _ := c.Spool.Read(es[0].Meta.BatchID)
	if !bytes.Equal(before, after) {
		t.Fatal("spool bytes changed")
	}
	// Reports waiting in the spool are not read again.
	if res, _ := c.Collect(context.Background()); res.Reports != 0 || res.Batches != 0 {
		t.Fatalf("reports in the spool were collected again: %+v", res)
	}
	if n, err := c.Flush(context.Background(), rec); err != nil || n != 1 || rec.batches[0].BatchID != es[0].Meta.BatchID {
		t.Fatalf("%d %v", n, err)
	}
}

func TestPermanentErrorsAndSplit(t *testing.T) {
	c, _ := newCollector(t, "list.json")
	c.Collect(context.Background())
	rec := &recorder{fail: []error{&api.Error{HTTPStatus: 413, Code: api.CodePayloadTooLarge}}}
	if _, err := c.Flush(context.Background(), rec); err != ErrStop {
		t.Fatalf("expected ErrStop after 413: %v", err)
	}
	es, _ := c.Spool.Pending()
	if len(es) != 2 || es[0].Meta.Documents+es[1].Meta.Documents != 6 {
		t.Fatalf("413 did not split the batch in two: %+v", es)
	}
	rec.fail = []error{&api.Error{HTTPStatus: 422, Code: api.CodeValidationFailed}}
	if n, err := c.Flush(context.Background(), rec); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if st := c.Spool.Stats(); st.RejectedBatches != 1 || st.PendingBatches != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestOversizedReportIsChunkedUnderLimit(t *testing.T) {
	c, _ := newCollector(t, "list.json")
	r, err := scanner.ParseReport(mustRead(t, "report-261205-2034.1737497.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	full, _, _ := encode(scanner.Batch{V: 1, BatchID: "01JF9B7N3Q5S7W9Y1A3C5E7G9H", Documents: []scanner.Document{{Kind: "report", Output: r.Raw}}})
	c.MaxCompressed = len(full) - 1 // the two-hit report must not fit in a single chunk
	docs, err := c.reportDocuments(r, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 2 || docs[0].Chunk.Count != 2 {
		t.Fatalf("%d chunks", len(docs))
	}
}

func mustRead(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "scanner", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
