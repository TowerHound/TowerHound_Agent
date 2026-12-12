package spool

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

func TestPutPendingOrderDeleteReject(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1796502880, 0)
	ids := []string{ulid.New(base), ulid.New(base.Add(time.Second)), ulid.New(base.Add(2 * time.Second))}
	for i := len(ids) - 1; i >= 0; i-- { // write in reverse order; Pending must return them in time order
		if err := s.Put([]byte("gz"), Meta{BatchID: ids[i], Documents: 1, Reports: []ReportChunk{{ScanID: "261205-2034.1737497", Count: 1}}}); err != nil {
			t.Fatal(err)
		}
	}
	es, _ := s.Pending()
	if len(es) != 3 || es[0].Meta.BatchID != ids[0] || es[2].Meta.BatchID != ids[2] {
		t.Fatalf("%+v", es)
	}
	if fi, _ := os.Stat(s.gz(ids[0])); fi.Mode().Perm() != 0o600 {
		t.Fatal("batch is not 0600")
	}
	if !s.InFlight()["261205-2034.1737497"] {
		t.Fatal("InFlight is empty")
	}
	s.Delete(ids[0])
	s.Reject(ids[1])
	st := s.Stats()
	if st.PendingBatches != 1 || st.RejectedBatches != 1 {
		t.Fatalf("%+v", st)
	}
	// Rejected batches older than 7 days are removed.
	old := time.Now().Add(-8 * 24 * time.Hour)
	os.Chtimes(filepath.Join(s.Dir, "rejected", ids[1]+".json.gz"), old, old)
	os.Chtimes(filepath.Join(s.Dir, "rejected", ids[1]+".meta.json"), old, old)
	s.PruneRejected(time.Now())
	if s.Stats().RejectedBatches != 0 {
		t.Fatal("old rejected batch was not removed")
	}
}

func TestEnforceDropsListBatchesFirst(t *testing.T) {
	s, _ := New(t.TempDir())
	s.Limit = 25
	base := time.Unix(1796502880, 0)
	rep := ulid.New(base)
	list1 := ulid.New(base.Add(time.Second))
	list2 := ulid.New(base.Add(2 * time.Second))
	s.Put(make([]byte, 10), Meta{BatchID: rep, Reports: []ReportChunk{{ScanID: "261205-2034.1737497", Count: 1}}})
	s.Put(make([]byte, 10), Meta{BatchID: list1, ListSHA256: "a"})
	s.Put(make([]byte, 10), Meta{BatchID: list2, ListSHA256: "b"})
	dropped, err := s.Enforce()
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 1 || dropped[0].BatchID != list1 {
		t.Fatalf("the oldest list batch should have been dropped first: %+v", dropped)
	}
	s.Limit = 5
	dropped, _ = s.Enforce()
	if len(dropped) != 2 || dropped[0].BatchID != list2 || dropped[1].BatchID != rep {
		t.Fatalf("%+v", dropped)
	}
}
