package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// testdata/*.json: real scanner engine output captured in a sandbox; see testdata/README.md for provenance.

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseListFixtures(t *testing.T) {
	cases := []struct {
		file                   string
		active, stopped, repts int
	}{
		{"list.json", 0, 0, 5},
		{"list-active.json", 1, 0, 3},
		{"list-after-kill.json", 0, 0, 3},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			l, err := ParseList(fixture(t, c.file))
			if err != nil {
				t.Fatal(err)
			}
			if len(l.Active) != c.active || len(l.Stopped) != c.stopped || len(l.Reports) != c.repts {
				t.Fatalf("active/stopped/reports = %d/%d/%d", len(l.Active), len(l.Stopped), len(l.Reports))
			}
			if l.SchemaVersion != "1.2" || l.ScannerVer != "2.0.1" || l.SigVersion != "2026120390478" {
				t.Fatalf("header %+v", l)
			}
			if l.HostID != "0f1e2d3c4b5a69788796a5b4c3d2e1f0" {
				t.Fatalf("host_id %q", l.HostID)
			}
		})
	}
	l, _ := ParseList(fixture(t, "list-active.json"))
	a := l.Active[0]
	if a.ScanID != "261205-2029.1698579" || a.State != "running" || a.Path != "/var/www/vhosts/big-site.example.com/" || a.StartedEpoch != 1796502566 {
		t.Fatalf("active scan %+v", a)
	}
}

func TestListAfterKillDropsKilledScan(t *testing.T) {
	// Verified engine behavior: a scan stopped with --kill does not appear in any array.
	before, _ := ParseList(fixture(t, "list-active.json"))
	after, _ := ParseList(fixture(t, "list-after-kill.json"))
	killed := before.Active[0].ScanID
	for _, g := range [][]ScanSummary{after.Active, after.Stopped, after.Reports} {
		for _, s := range g {
			if s.ScanID == killed {
				t.Fatalf("%s still listed after kill", killed)
			}
		}
	}
}

func TestParseReportFixtures(t *testing.T) {
	cases := map[string]int{
		"261205-2028.1687211": 2,
		"261205-2028.1690581": 0,
		"261205-2029.1694636": 0,
		"261205-2034.1737497": 2,
		"261205-2034.1742591": 0,
	}
	for id, hits := range cases {
		r, err := ParseReport(fixture(t, "report-"+id+".json"), id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if r.ScanID != id || r.Hits != hits || r.CompletedEpoch == 0 {
			t.Fatalf("%s: %+v", id, r)
		}
	}
	if _, err := ParseReport(fixture(t, "report-261205-2028.1687211.json"), "261205-2034.1737497"); err == nil {
		t.Fatal("report with the wrong SCANID was accepted")
	}
}

func TestReportRawPreservesFieldsAndSpecialFileNames(t *testing.T) {
	r, err := ParseReport(fixture(t, "report-261205-2034.1737497.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	json.Unmarshal(r.Raw, &got)
	json.Unmarshal(fixture(t, "report-261205-2034.1737497.json"), &want)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("Raw does not match the engine output content")
	}
	if !bytes.Contains(r.Raw, []byte(`class wp \"quoté\".php`)) {
		t.Fatal("file name with quotes/non-ASCII characters was not preserved")
	}
	// range_days: a string for -a scans, a number for -r scans; both must be kept as is.
	if !bytes.Contains(r.Raw, []byte(`"range_days":"all"`)) {
		t.Fatal(`range_days "all" was not preserved`)
	}
	r2, _ := ParseReport(fixture(t, "report-261205-2034.1742591.json"), "")
	if !bytes.Contains(r2.Raw, []byte(`"range_days":1`)) {
		t.Fatal("numeric range_days was not preserved")
	}
}

func TestRejectsWrongSchemaAndShape(t *testing.T) {
	bad := map[string]string{
		"schema 2":     `{"schema_version":"2.0","type":"report_list","active":[],"stopped":[],"reports":[]}`,
		"type":         `{"schema_version":"1.2","type":"x","active":[],"stopped":[],"reports":[]}`,
		"stopped null": `{"schema_version":"1.2","type":"report_list","active":[],"stopped":null,"reports":[]}`,
		"bad scan_id":  `{"schema_version":"1.2","type":"report_list","active":[],"stopped":[],"reports":[{"scan_id":"../x"}]}`,
		"no json":      `scanner: command not found`,
	}
	for name, in := range bad {
		if _, err := ParseList([]byte(in)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	_, err := ParseList([]byte(bad["schema 2"]))
	if !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema: %v", err)
	}
	if _, err := ParseReport([]byte(`{"schema_version":"1.2","reports":[]}`), ""); err == nil {
		t.Error("empty reports was accepted")
	}
	if _, err := ParseReport([]byte(`{"schema_version":"1.2","reports":[{"scan_id":"261205-2034.1737497"}]}`), ""); err == nil {
		t.Error("report without hits was accepted")
	}
}

func TestExtractJSONToleratesBannerAndInvalidUTF8(t *testing.T) {
	in := append([]byte("Scanner Engine v2.0.1\n\n"), fixture(t, "list.json")...)
	in = append(in, []byte("\ntrailing noise\n")...)
	if _, err := ParseList(in); err != nil {
		t.Fatalf("output with banner: %v", err)
	}
	raw, err := ExtractJSON([]byte("{\"file\":\"/home/u/\xff\xfe.php\"}"))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) || !strings.Contains(string(raw), "�") {
		t.Fatalf("invalid UTF-8 was not fixed: %q", raw)
	}
}

// The protocol's example batch (docs/agent-protocol/examples/ingest-request.json in the API repo) was built
// from these fixtures; the documents produced by the parser must match it in content.
func TestDocumentsMatchProtocolExample(t *testing.T) {
	var example struct {
		V         int               `json:"v"`
		Documents []json.RawMessage `json:"documents"`
	}
	if err := json.Unmarshal(fixture(t, "ingest-request.json"), &example); err != nil {
		t.Fatal(err)
	}
	l, err := ParseList(fixture(t, "list.json"))
	if err != nil {
		t.Fatal(err)
	}
	docs := []Document{ListDocument(l, time.Unix(1796502878, 0))}
	for _, id := range []string{"261205-2034.1742591", "261205-2034.1737497"} { // newest first (§7.2)
		r, err := ParseReport(fixture(t, "report-"+id+".json"), id)
		if err != nil {
			t.Fatal(err)
		}
		d, err := ReportDocuments(r, time.Unix(1796502879, 0), 0)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, d...)
	}
	if len(docs) != len(example.Documents) {
		t.Fatalf("%d documents, example has %d", len(docs), len(example.Documents))
	}
	for i, d := range docs {
		b, _ := json.Marshal(d)
		var got, want any
		json.Unmarshal(b, &got)
		json.Unmarshal(example.Documents[i], &want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("document %d (%s %s) differs from the example\n got: %s", i, d.Kind, d.ScanID, b)
		}
	}
}

func TestReportChunking(t *testing.T) {
	r, _ := ParseReport(fixture(t, "report-261205-2034.1737497.json"), "")
	docs, err := ReportDocuments(r, time.Unix(1, 0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 2 {
		t.Fatalf("%d chunks", len(docs))
	}
	for i, d := range docs {
		if d.Chunk.Index != i || d.Chunk.Count != 2 || d.ScanID != r.ScanID {
			t.Fatalf("chunk %d: %+v", i, d.Chunk)
		}
		var v struct {
			SchemaVersion string `json:"schema_version"`
			Reports       []struct {
				ScanID    string `json:"scan_id"`
				TotalHits int    `json:"total_hits"`
				Summary   any    `json:"summary"`
				Hits      []struct {
					Index int `json:"index"`
				} `json:"hits"`
			} `json:"reports"`
		}
		if err := json.Unmarshal(d.Output, &v); err != nil {
			t.Fatal(err)
		}
		rep := v.Reports[0]
		if v.SchemaVersion != "1.2" || rep.ScanID != r.ScanID || rep.TotalHits != 2 || rep.Summary == nil {
			t.Fatalf("chunk %d header is incomplete: %s", i, d.Output)
		}
		if len(rep.Hits) != 1 || rep.Hits[0].Index != i+1 {
			t.Fatalf("chunk %d hits %+v (original index must be preserved)", i, rep.Hits)
		}
	}
}

type fakeRunner map[string][]byte

func (f fakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	if out, ok := f[strings.Join(args, " ")]; ok {
		return out, nil
	}
	return nil, fmt.Errorf("unexpected argv %v", args)
}

func TestReadHelpersUseContractArgv(t *testing.T) {
	r := fakeRunner{
		"--json-report list":                fixture(t, "list.json"),
		"--json-report 261205-2034.1737497": fixture(t, "report-261205-2034.1737497.json"),
	}
	if _, err := ReadList(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadReport(context.Background(), r, "261205-2034.1737497"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadReport(context.Background(), r, "-a /"); err == nil {
		t.Fatal("a non-SCANID argument must not be passed to the scanner engine")
	}
}
