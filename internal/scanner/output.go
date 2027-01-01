// Package scanner reads the --json-report output of the scanner engine and turns it into
// the ingest documents defined by the protocol. The output field of a document is the engine output itself:
// the agent never removes, adds or renames fields (protocol §7.2). Only the fields needed for decisions
// are read here.
package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ScanIDPattern is the SCANID pattern from protocol §6.4.
var ScanIDPattern = regexp.MustCompile(`^[0-9]{6}-[0-9]{4}\.[0-9]{1,10}$`)

// ValidScanID reports whether s matches the SCANID format.
func ValidScanID(s string) bool { return ScanIDPattern.MatchString(s) }

// ErrUnsupportedSchema means the report JSON major version is not 1 (the API also returns 422 unsupported_scanner_schema).
var ErrUnsupportedSchema = errors.New("scanner: unsupported schema_version (expected 1.x)")

// ScanSummary holds the fields of a list.active/stopped/reports entry that the agent uses.
type ScanSummary struct {
	ScanID         string `json:"scan_id"`
	Path           string `json:"path"`
	State          string `json:"state"`
	StartedEpoch   int64  `json:"started_epoch"`
	CompletedEpoch int64  `json:"completed_epoch"`
}

// List is the output of `scanner --json-report list`.
type List struct {
	Raw           json.RawMessage // compacted, content unchanged
	SchemaVersion string
	ScannerVer    string
	SigVersion    string
	HostID        string
	Active        []ScanSummary
	Stopped       []ScanSummary
	Reports       []ScanSummary
}

// Report is the output of `scanner --json-report <SCANID>`.
type Report struct {
	Raw            json.RawMessage
	SchemaVersion  string
	ScanID         string
	CompletedEpoch int64
	Hits           int
}

// ExtractJSON extracts the JSON document from the engine stdout. Normally the output is JSON only; if there
// is a leading banner line or trailing noise, a single value is read starting at the first line that begins
// with "{". Invalid UTF-8 bytes (Linux file names are bytes) are replaced with U+FFFD; otherwise the API
// would reject the body with invalid_json and the batch could never be delivered.
func ExtractJSON(out []byte) (json.RawMessage, error) {
	start := -1
	for i := 0; i < len(out); i++ {
		if out[i] == '{' && (i == 0 || out[i-1] == '\n' || isSpaceOnlyPrefix(out[:i])) {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, errors.New("scanner: no JSON object in output")
	}
	data := out[start:]
	if !utf8.Valid(data) {
		data = []byte(strings.ToValidUTF8(string(data), "�"))
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("scanner: could not decode JSON: %w", err)
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func isSpaceOnlyPrefix(b []byte) bool { return len(bytes.TrimSpace(b)) == 0 }

// ParseList validates and parses the list output.
func ParseList(out []byte) (*List, error) {
	raw, err := ExtractJSON(out)
	if err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("scanner: list is not an object: %w", err)
	}
	var v struct {
		SchemaVersion string `json:"schema_version"`
		Type          string `json:"type"`
		Scanner       struct {
			Version    string `json:"version"`
			SigVersion string `json:"sig_version"`
		} `json:"scanner"`
		Host struct {
			HostID string `json:"host_id"`
		} `json:"host"`
		Active  []ScanSummary `json:"active"`
		Stopped []ScanSummary `json:"stopped"`
		Reports []ScanSummary `json:"reports"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("scanner: could not decode list: %w", err)
	}
	if !strings.HasPrefix(v.SchemaVersion, "1.") {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedSchema, v.SchemaVersion)
	}
	if v.Type != "report_list" {
		return nil, fmt.Errorf("scanner: list type = %q, expected report_list", v.Type)
	}
	for _, k := range []string{"active", "stopped", "reports"} {
		if !isJSONArray(top[k]) {
			return nil, fmt.Errorf("scanner: list.%s is not an array", k)
		}
	}
	for _, group := range [][]ScanSummary{v.Active, v.Stopped, v.Reports} {
		for _, s := range group {
			if !ValidScanID(s.ScanID) {
				return nil, fmt.Errorf("scanner: invalid scan_id %q in list", s.ScanID)
			}
		}
	}
	return &List{
		Raw: raw, SchemaVersion: v.SchemaVersion, ScannerVer: v.Scanner.Version, SigVersion: v.Scanner.SigVersion,
		HostID: v.Host.HostID, Active: v.Active, Stopped: v.Stopped, Reports: v.Reports,
	}, nil
}

// ParseReport validates the report output; if wantScanID is not empty it checks that the report belongs to that scan.
func ParseReport(out []byte, wantScanID string) (*Report, error) {
	raw, err := ExtractJSON(out)
	if err != nil {
		return nil, err
	}
	var v struct {
		SchemaVersion string                       `json:"schema_version"`
		Reports       []map[string]json.RawMessage `json:"reports"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("scanner: could not decode report: %w", err)
	}
	if !strings.HasPrefix(v.SchemaVersion, "1.") {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedSchema, v.SchemaVersion)
	}
	if len(v.Reports) != 1 {
		return nil, fmt.Errorf("scanner: report contains %d entries, expected 1", len(v.Reports))
	}
	rep := v.Reports[0]
	var scanID string
	if err := json.Unmarshal(rep["scan_id"], &scanID); err != nil || !ValidScanID(scanID) {
		return nil, fmt.Errorf("scanner: invalid scan_id %s in report", rep["scan_id"])
	}
	if wantScanID != "" && scanID != wantScanID {
		return nil, fmt.Errorf("scanner: requested %s, but the report is for %s", wantScanID, scanID)
	}
	var hits []json.RawMessage
	if err := json.Unmarshal(rep["hits"], &hits); err != nil || !isJSONArray(rep["hits"]) {
		return nil, fmt.Errorf("scanner: report %s has no hits array", scanID)
	}
	var completed int64
	_ = json.Unmarshal(rep["completed_epoch"], &completed)
	return &Report{Raw: raw, SchemaVersion: v.SchemaVersion, ScanID: scanID, CompletedEpoch: completed, Hits: len(hits)}, nil
}

func isJSONArray(r json.RawMessage) bool {
	t := bytes.TrimSpace(r)
	return len(t) > 0 && t[0] == '['
}

// Hit is the part of a report hit the command executor needs to describe what an action changed.
type Hit struct {
	File           string `json:"file"` // as in the documents for the API: invalid UTF-8 is replaced
	Signature      string `json:"signature"`
	Quarantined    bool   `json:"quarantined"`
	QuarantinePath string `json:"quarantine_path"`
	// Name is File as it is on the disk. File names are bytes, which JSON cannot carry.
	Name string `json:"-"`
}

// ReadHits returns the hits of a finished scan (`scanner --json-report <SCANID>`).
func ReadHits(ctx context.Context, r Runner, scanID string) ([]Hit, error) {
	if !ValidScanID(scanID) {
		return nil, errors.New("scanner: invalid SCANID")
	}
	out, err := r.Run(ctx, "--json-report", scanID)
	if err != nil {
		return nil, err
	}
	// Each byte becomes the character with its number and is turned back after decoding.
	chars := make([]rune, len(out))
	for i, b := range out {
		chars[i] = rune(b)
	}
	rep, err := ParseReport([]byte(string(chars)), scanID)
	if err != nil {
		return nil, err
	}
	var v struct {
		Reports []struct {
			Hits []Hit `json:"hits"`
		} `json:"reports"`
	}
	if err := json.Unmarshal(rep.Raw, &v); err != nil || len(v.Reports) != 1 {
		return nil, fmt.Errorf("scanner: could not decode hits of %s", scanID)
	}
	hits := v.Reports[0].Hits
	for i := range hits {
		h := &hits[i]
		h.Name = fromChars(h.File)
		h.File, h.Signature = Printable(h.Name), Printable(fromChars(h.Signature))
		h.QuarantinePath = fromChars(h.QuarantinePath)
	}
	return hits, nil
}

func fromChars(s string) string {
	b := make([]byte, 0, len(s))
	for _, c := range s {
		if c > 0xff { // only from a \u escape
			b = utf8.AppendRune(b, c)
		} else {
			b = append(b, byte(c))
		}
	}
	return string(b)
}

// Printable replaces invalid UTF-8 in a path the way ExtractJSON does in a whole document, which makes it the path the
// API knows the file by.
func Printable(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }
