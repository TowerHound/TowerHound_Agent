package metrics

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
)

// recSender records every body and answers with the next scripted error (nil = 202).
type recSender struct {
	bodies [][]byte
	errs   []error
}

func (r *recSender) Metrics(_ context.Context, gz []byte) (*api.MetricsResponse, error) {
	r.bodies = append(r.bodies, append([]byte(nil), gz...))
	if len(r.errs) > 0 {
		err := r.errs[0]
		r.errs = r.errs[1:]
		if err != nil {
			return nil, err
		}
	}
	return &api.MetricsResponse{Status: "accepted"}, nil
}

func testSpool(t *testing.T) *Spool {
	t.Helper()
	s, err := NewSpool(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func samples(start int64, n int) []Sample {
	out := make([]Sample, n)
	for i := range out {
		up := int64(1000 + i*60)
		out[i] = Sample{ObservedAt: start + int64(i)*60, UptimeSeconds: &up, CPU: &CPU{Cores: 8, Load1: 0.5}, Memory: &Memory{TotalBytes: 1 << 30}}
	}
	return out
}

func inv() *Inventory {
	return &Inventory{Filesystems: []string{"/"}, Interfaces: []string{"eth0"}, Services: []string{"nginx.service"}}
}

func TestSpoolResendsSameBytes(t *testing.T) {
	s := testSpool(t)
	now := time.Unix(1796502905, 0)
	if n, err := s.Write(samples(1796502660, 5), inv(), now); err != nil || n != 1 {
		t.Fatalf("write %d %v", n, err)
	}
	snd := &recSender{errs: []error{errors.New("connection refused"), &api.Error{HTTPStatus: 503, Code: api.CodeMaintenance}, nil}}
	for i := 0; i < 2; i++ {
		if _, err := s.Flush(context.Background(), snd, func() time.Time { return now }); err == nil {
			t.Fatal("a failed send must stop the round")
		}
	}
	if sent, err := s.Flush(context.Background(), snd, func() time.Time { return now }); err != nil || sent != 1 {
		t.Fatalf("sent %d %v", sent, err)
	}
	if len(snd.bodies) != 3 || !bytes.Equal(snd.bodies[0], snd.bodies[1]) || !bytes.Equal(snd.bodies[1], snd.bodies[2]) {
		t.Fatal("every retry must send the spooled bytes unchanged")
	}
	b, err := Decode(snd.bodies[0])
	if err != nil || b.V != 1 || len(b.Samples) != 5 || b.CreatedAt != now.Unix() || b.Inventory == nil {
		t.Fatalf("batch %+v %v", b, err)
	}
	if n, _ := s.Stats(); n != 0 {
		t.Fatal("a delivered batch must be removed")
	}
}

func TestSpool413SplitsAnd422Drops(t *testing.T) {
	s := testSpool(t)
	now := time.Unix(1796502905, 0)
	s.Write(samples(1796502000, 10), inv(), now)
	snd := &recSender{errs: []error{&api.Error{HTTPStatus: 413, Code: api.CodePayloadTooLarge}}}
	if _, err := s.Flush(context.Background(), snd, func() time.Time { return now }); !errors.Is(err, ErrStop) {
		t.Fatalf("413: %v", err)
	}
	es, _ := s.Pending()
	if len(es) != 2 || es[0].Meta.Samples+es[1].Meta.Samples != 10 {
		t.Fatalf("413 must split the batch in two: %+v", es)
	}
	orig, _ := Decode(snd.bodies[0])
	for _, e := range es {
		if e.Meta.BatchID == orig.BatchID {
			t.Fatal("halves need new batch_ids")
		}
	}
	snd = &recSender{errs: []error{&api.Error{HTTPStatus: 422, Code: api.CodeValidationFailed, Fields: map[string][]string{"samples.0.cpu.cores": {"x"}}}, nil}}
	if sent, err := s.Flush(context.Background(), snd, func() time.Time { return now }); err != nil || sent != 1 {
		t.Fatalf("sent %d %v", sent, err)
	}
	if n, _ := s.Stats(); n != 0 {
		t.Fatal("a 422 batch must be dropped, not retried")
	}
}

func TestSpoolLimits(t *testing.T) {
	s := testSpool(t)
	now := time.Unix(1796502905, 0)
	s.Write(samples(now.Unix()-25*3600, 2), inv(), now.Add(-25*time.Hour)) // holds a sample older than 24 h
	s.Write(samples(now.Unix()-3600, 2), inv(), now.Add(-time.Hour))
	s.Write(samples(now.Unix()-600, 2), inv(), now.Add(-10*time.Minute))
	if dropped := s.Enforce(now); dropped != 1 {
		t.Fatalf("dropped %d", dropped)
	}
	es, _ := s.Pending()
	s.Limit = es[1].Size // only the newest fits
	if dropped := s.Enforce(now); dropped != 1 {
		t.Fatalf("size limit dropped %d", dropped)
	}
	es2, _ := s.Pending()
	if len(es2) != 1 || es2[0].Meta.BatchID != es[1].Meta.BatchID {
		t.Fatal("the oldest batch must go first")
	}
}

func TestSpoolWriteSplitsLargeBatches(t *testing.T) {
	s := testSpool(t)
	now := time.Unix(1796502905, 0)
	n, err := s.Write(samples(1796400000, 400), inv(), now)
	if err != nil || n != 2 {
		t.Fatalf("400 samples → %d batches, %v", n, err)
	}
	s2 := testSpool(t)
	full, _, _ := Encode(Batch{V: 1, BatchID: "01JFA2M7X0K4D9Q3T5V8W1Y6Z2", CreatedAt: now.Unix(), Samples: samples(1796400000, 8), Inventory: inv()})
	// Force size-based splitting. The random batch id moves the compressed size by a few bytes, so leave a margin.
	s2.MaxCompressed = len(full) * 9 / 10
	if n, err := s2.Write(samples(1796400000, 8), inv(), now); err != nil || n < 2 {
		t.Fatalf("size split → %d batches, %v", n, err)
	}
}
