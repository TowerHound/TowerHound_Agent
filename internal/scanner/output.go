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
// with "{". Invalid UTF-8 bytes (Linux file names are bytes) are written out as Printable does; otherwise the API
// would reject the body with invalid_json and the batch could never be delivered.
func ExtractJSON(out []byte) (json.RawMessage, error) { return extractJSON(printableJSON(out)) }

// extractJSON does the same with valid UTF-8 and leaves the names in it as they are.
func extractJSON(out []byte) (json.RawMessage, error) {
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
	dec := json.NewDecoder(bytes.NewReader(out[start:]))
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
	return parseReport(printableJSON(out), wantScanID)
}

func parseReport(out []byte, wantScanID string) (*Report, error) {
	raw, err := extractJSON(out)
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
	File           string `json:"file"` // as in the documents for the API, see Printable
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
	rep, err := parseReport([]byte(string(chars)), scanID)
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

// Printable returns a path the way the API knows the file. JSON cannot carry a byte that is not UTF-8, so it is written
// as \xHH with upper case digits. A backslash that already has such digits behind it becomes \x5C: no two paths look the
// same.
func Printable(s string) string {
	if utf8.ValidString(s) && !strings.Contains(s, `\x`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 || isEscape(s[i:]) {
			fmt.Fprintf(&b, `\x%02X`, s[i])
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// KnownAs reports whether the API may know the file with this path as shown. Up to version 0.1.24 the agent replaced
// bytes that are not UTF-8 with U+FFFD, and the API still has such records; several files can have the same one.
func KnownAs(path, shown string) bool {
	return Printable(path) == shown || strings.ToValidUTF8(path, "\uFFFD") == shown
}

// isEscape reports whether s starts with \xHH as Printable writes it.
func isEscape(s string) bool {
	return len(s) >= 4 && s[0] == '\\' && s[1] == 'x' && isHex(s[2]) && isHex(s[3])
}

func isHex(c byte) bool { return '0' <= c && c <= '9' || 'A' <= c && c <= 'F' }

// printableJSON does in a JSON document, where a backslash is written as two, what Printable does in a path.
func printableJSON(doc []byte) []byte {
	if utf8.Valid(doc) && !bytes.Contains(doc, []byte(`\\x`)) {
		return doc
	}
	out := make([]byte, 0, len(doc)+len(doc)/8)
	for i := 0; i < len(doc); {
		if doc[i] == '\\' && i+1 < len(doc) { // an escape of JSON: two characters, which belong together
			if doc[i+1] == '\\' && isEscape(string(doc[i+1:min(i+5, len(doc))])) {
				out = append(out, `\\x5C`...)
			} else {
				out = append(out, doc[i])
				if doc[i+1] >= utf8.RuneSelf { // no escape; the byte is looked at by itself
					i++
					continue
				}
				out = append(out, doc[i+1])
			}
			i += 2
			continue
		}
		r, size := utf8.DecodeRune(doc[i:])
		if r == utf8.RuneError && size == 1 {
			out = fmt.Appendf(out, `\\x%02X`, doc[i])
		} else {
			out = append(out, doc[i:i+size]...)
		}
		i += size
	}
	return out
}
