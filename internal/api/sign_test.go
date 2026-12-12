package api

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/identity"
)

// In testdata/test-vectors.json the request vectors are identical to the agent protocol test vectors;
// the command vector uses an English sample name and was re-signed with the same public test key.
type vectors struct {
	Keys struct {
		Agent struct {
			SeedHex   string `json:"seed_hex"`
			PublicKey string `json:"public_key"`
		} `json:"agent"`
	} `json:"keys"`
	Requests []struct {
		Name            string            `json:"name"`
		Method          string            `json:"method"`
		RequestTarget   string            `json:"request_target"`
		AgentID         string            `json:"agent_id"`
		Timestamp       string            `json:"timestamp"`
		Nonce           string            `json:"nonce"`
		Body            string            `json:"body"`
		BodySHA256      string            `json:"body_sha256"`
		CanonicalString string            `json:"canonical_string"`
		Signature       string            `json:"signature"`
		Headers         map[string]string `json:"headers"`
	} `json:"requests"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile("testdata/test-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRequestSignaturesMatchProtocolVectors(t *testing.T) {
	v := loadVectors(t)
	seed, _ := hex.DecodeString(v.Keys.Agent.SeedHex)
	key, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if key.PublicKeyBase64() != v.Keys.Agent.PublicKey {
		t.Fatalf("public key does not match the vector")
	}
	if len(v.Requests) != 3 {
		t.Fatalf("expected 3 request vectors, got %d", len(v.Requests))
	}
	for _, r := range v.Requests {
		t.Run(r.Name, func(t *testing.T) {
			if got := BodySHA256([]byte(r.Body)); got != r.BodySHA256 {
				t.Fatalf("body digest %s, want %s", got, r.BodySHA256)
			}
			if got := CanonicalString(r.Method, r.RequestTarget, r.AgentID, r.Timestamp, r.Nonce, r.BodySHA256); got != r.CanonicalString {
				t.Fatalf("canonical string\n%q\nwant\n%q", got, r.CanonicalString)
			}
			ts, _ := strconv.ParseInt(r.Timestamp, 10, 64)
			h := SignedHeaders(key, r.Method, r.RequestTarget, r.AgentID, ts, r.Nonce, []byte(r.Body))
			if len(h) != len(r.Headers) {
				t.Fatalf("header count %d, want %d (%v)", len(h), len(r.Headers), h)
			}
			for k, want := range r.Headers {
				if h[k] != want {
					t.Errorf("%s = %q, want %q", k, h[k], want)
				}
			}
		})
	}
}

func TestIntervalsClamp(t *testing.T) {
	got := Intervals{Heartbeat: 5, CommandPoll: 0, IngestActive: 1000, IngestIdle: 120}.Clamp()
	want := Intervals{Heartbeat: 30, CommandPoll: 10, IngestActive: 300, IngestIdle: 120}
	if got != want {
		t.Fatalf("%+v, want %+v", got, want)
	}
}

func TestCommandResultMarshal(t *testing.T) {
	failed := CommandResult{V: 1, Status: "failed", StartedAt: 10, FinishedAt: 11,
		Execution: &Execution{ExitCode: nil, Argv: []string{"scanner", "-q", "261205-2034.1737497"}},
		Error:     &CommandError{Code: "exec_error", Message: "x"}}
	b, err := json.Marshal(failed)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid JSON %s: %v", b, err)
	}
	if v, ok := m["exit_code"]; !ok || v != nil {
		t.Fatalf("exit_code must be null: %s", b)
	}
	for _, k := range []string{"v", "status", "started_at", "finished_at", "argv", "error"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("%s missing: %s", k, b)
		}
	}
	rejected, _ := json.Marshal(CommandResult{V: 1, Status: "rejected", FinishedAt: 5, Error: &CommandError{Code: "policy_denied", Message: "m"}})
	if string(rejected) != `{"v":1,"status":"rejected","finished_at":5,"error":{"code":"policy_denied","message":"m"}}` {
		t.Fatalf("rejected body: %s", rejected)
	}
}

func TestBackoffFullJitterBounds(t *testing.T) {
	b := NewBackoff()
	for i := 0; i < 20; i++ {
		d := b.Next()
		if d < 0 || d > b.Max {
			t.Fatalf("attempt %d: %v out of bounds", i, d)
		}
	}
	b.Reset()
	for i := 0; i < 50; i++ {
		b2 := NewBackoff()
		if d := b2.Next(); d > 2e9 {
			t.Fatalf("first attempt must not exceed 2 s: %v", d)
		}
	}
}
