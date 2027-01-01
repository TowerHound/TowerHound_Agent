// Package mockapi is a small in-memory mock API implementing the /agent/v1 protocol for agent development
// and end-to-end tests. It genuinely verifies signatures in the order of protocol §3.3, and decompresses
// ingest batches to check the document format. Not used in production (not linked into the agent binary).
package mockapi

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/identity"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/system"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// Event is a request seen by the mock API.
type Event struct {
	At     time.Time
	Method string
	Path   string
	Status int
	Note   string
}

// Ingest is a received batch.
type Ingest struct {
	BatchID string
	Body    []byte // decompressed JSON
	Batch   scanner.Batch
}

// Server is the mock API.
type Server struct {
	Prefix    string // "/agent/v1"
	Intervals api.Intervals
	Now       func() time.Time

	mu        sync.Mutex
	tokens    map[string]bool // token → already used
	agents    map[string]ed25519.PublicKey
	revoked   map[string]bool
	nonces    map[string]bool
	batches   map[string]string // batch_id → body hash
	queue     []api.CommandEnvelope
	Events    []Event
	Ingests   []Ingest
	Heartbeat []api.HeartbeatRequest
	Results   map[string][]json.RawMessage
	Enrolls   []api.EnrollRequest
	// Deregisters holds the received deregister bodies (read under the lock or after the agent stopped).
	Deregisters []api.DeregisterRequest
	// Update, if set, returns the heartbeat `update` value (a release envelope, protocol §8.2); called under the lock.
	Update func() json.RawMessage
	// MetricsPlan, if set, is returned as heartbeat metrics_plan while the agent's plan_sha256 differs from its sha256.
	MetricsPlan json.RawMessage
	// Metrics holds the received metric batches (decompressed bodies, in arrival order).
	Metrics [][]byte
	// MetricsStatus, if set, decides the status of a metrics request before it is accepted (0 = accept); tests use it
	// to answer 413/422/503.
	MetricsStatus func(body []byte) int
	// AppsPlan, if set, is returned as heartbeat apps: the agent sends its project inventory.
	AppsPlan *api.AppsPlan
	// SystemPlan, if set, is returned as heartbeat system: the agent sends its inventory of the operating system.
	SystemPlan *api.SystemPlan
	// Systems holds the received ones; SystemStatus, if set, decides the status before one is accepted (0 = accept).
	Systems      []api.SystemSnapshot
	SystemStatus func(api.SystemSnapshot) int
	// Realtime, if set, is returned as heartbeat realtime: the agent watches the sites for changed files.
	Realtime *api.RealtimePlan
	// AppsParts holds the received inventory parts, in arrival order.
	AppsParts []api.AppsSnapshot
	// AppsStatus, if set, decides the status of an inventory part before it is accepted (0 = accept).
	AppsStatus func(p api.AppsSnapshot) int
	// SkewOnce, when true, makes the next request return clock_skew (to exercise the client's §3.4 behavior).
	SkewOnce bool
	OnEvent  func(Event)
}

// New returns an empty mock API.
func New(tokens ...string) *Server {
	s := &Server{Prefix: "/agent/v1", Intervals: api.DefaultIntervals, tokens: map[string]bool{}, agents: map[string]ed25519.PublicKey{},
		revoked: map[string]bool{}, nonces: map[string]bool{}, batches: map[string]string{}, Results: map[string][]json.RawMessage{}}
	for _, t := range tokens {
		s.tokens[t] = false
	}
	return s
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// QueueCommand queues a command envelope to be handed out on the next poll.
func (s *Server) QueueCommand(env api.CommandEnvelope) {
	s.mu.Lock()
	s.queue = append(s.queue, env)
	s.mu.Unlock()
}

// Revoke revokes an agent identity (removal from the panel).
func (s *Server) Revoke(agentID string) {
	s.mu.Lock()
	s.revoked[agentID] = true
	s.mu.Unlock()
}

// AgentIDs returns the enrolled agents.
func (s *Server) AgentIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id := range s.agents {
		out = append(out, id)
	}
	return out
}

// Snapshot returns a copy of the recorded events.
func (s *Server) Snapshot() (events []Event, ingests []Ingest, heartbeats []api.HeartbeatRequest, results map[string][]json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res := map[string][]json.RawMessage{}
	for k, v := range s.Results {
		res[k] = append([]json.RawMessage(nil), v...)
	}
	return append([]Event(nil), s.Events...), append([]Ingest(nil), s.Ingests...), append([]api.HeartbeatRequest(nil), s.Heartbeat...), res
}

func (s *Server) record(r *http.Request, status int, note string) {
	e := Event{At: s.now(), Method: r.Method, Path: r.URL.RequestURI(), Status: status, Note: note}
	s.Events = append(s.Events, e)
	if s.OnEvent != nil {
		s.OnEvent(e)
	}
}

func writeErr(w http.ResponseWriter, status int, code, msg string, extra map[string]any) {
	e := map[string]any{"code": code, "message": msg, "retryable": status >= 500 || status == 429}
	for k, v := range extra {
		e[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": e})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

var (
	hexNonce = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	resultRe = regexp.MustCompile(`^/commands/([0-9A-HJKMNP-TV-Z]{26})/result$`)
)

// ServeHTTP routes to the endpoints after protocol §3.3 verification.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	status, note := s.serve(w, r)
	s.record(r, status, note)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) (int, string) {
	path, ok := strings.CutPrefix(r.URL.Path, s.Prefix)
	if !ok {
		writeErr(w, 404, "not_found", "path not found", nil)
		return 404, ""
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 6<<20))
	h := r.Header
	agentID := h.Get(api.HeaderAgent)
	ts, nonce, sum, sigB64 := h.Get(api.HeaderTimestamp), h.Get(api.HeaderNonce), h.Get(api.HeaderBodyHash), h.Get(api.HeaderSignature)
	enroll := path == "/enroll" && r.Method == http.MethodPost

	// 1. headers
	tsInt, err := strconv.ParseInt(ts, 10, 64)
	sig, serr := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || !hexNonce.MatchString(nonce) || !hex64.MatchString(sum) || serr != nil || len(sig) != 64 || (!enroll && agentID == "") || (enroll && agentID != "") {
		writeErr(w, 400, "missing_signature_headers", "signature headers missing or malformed", nil)
		return 400, "missing_signature_headers"
	}
	// 2. clock
	now := s.now().Unix()
	if s.SkewOnce || tsInt-now > 300 || now-tsInt > 300 {
		s.SkewOnce = false
		writeErr(w, 401, "clock_skew", "clock skew", map[string]any{"server_time": now})
		return 401, "clock_skew"
	}
	// 3. agent
	var pub ed25519.PublicKey
	if !enroll {
		if s.revoked[agentID] {
			writeErr(w, 401, "agent_revoked", "server removed", nil)
			return 401, "agent_revoked"
		}
		if pub = s.agents[agentID]; pub == nil {
			writeErr(w, 401, "unknown_agent", "unknown agent", nil)
			return 401, "unknown_agent"
		}
	}
	// 4. body hash (compressed bytes)
	if api.BodySHA256(raw) != sum {
		writeErr(w, 400, "content_hash_mismatch", "body hash mismatch", nil)
		return 400, "content_hash_mismatch"
	}
	// 5. signature
	var enrollReq api.EnrollRequest
	if enroll {
		if json.Unmarshal(raw, &enrollReq) != nil {
			writeErr(w, 400, "invalid_json", "json", nil)
			return 400, "invalid_json"
		}
		k, err := base64.StdEncoding.DecodeString(enrollReq.PublicKey)
		if err != nil || len(k) != ed25519.PublicKeySize {
			writeErr(w, 422, "validation_failed", "public_key", nil)
			return 422, "validation_failed"
		}
		pub = k
	}
	canon := api.CanonicalString(r.Method, r.URL.RequestURI(), agentID, ts, nonce, sum)
	if !ed25519.Verify(pub, []byte(canon), sig) {
		writeErr(w, 401, "bad_signature", "invalid signature", nil)
		return 401, "bad_signature"
	}
	// 6. nonce
	nk := agentID + ":" + nonce
	if enroll {
		nk = "enroll:" + enrollReq.PublicKey + ":" + nonce
	}
	if s.nonces[nk] {
		writeErr(w, 401, "replayed_request", "nonce replayed", nil)
		return 401, "replayed_request"
	}
	s.nonces[nk] = true
	if ua := r.Header.Get("User-Agent"); !strings.HasPrefix(ua, "towerhound-agent/") {
		writeErr(w, 400, "validation_failed", "User-Agent", nil)
		return 400, "user-agent"
	}

	switch {
	case enroll:
		return s.enroll(w, enrollReq)
	case path == "/heartbeat" && r.Method == http.MethodPost:
		return s.heartbeat(w, raw)
	case path == "/commands/next" && r.Method == http.MethodGet:
		if len(s.queue) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return 204, ""
		}
		env := s.queue[0]
		s.queue = s.queue[1:]
		writeJSON(w, 200, map[string]any{"command": env})
		return 200, "command " + env.ID
	case resultRe.MatchString(path) && r.Method == http.MethodPost:
		id := resultRe.FindStringSubmatch(path)[1]
		var res struct {
			Status string `json:"status"`
			Error  *struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &res) != nil {
			writeErr(w, 400, "invalid_json", "json", nil)
			return 400, "invalid_json"
		}
		s.Results[id] = append(s.Results[id], raw)
		writeJSON(w, 200, map[string]any{"id": id, "status": res.Status})
		note := res.Status
		if res.Error != nil {
			note += " " + res.Error.Code
		}
		return 200, note
	case path == "/ingest" && r.Method == http.MethodPost:
		return s.ingest(w, r, raw, sum)
	case path == "/metrics" && r.Method == http.MethodPost:
		return s.metrics(w, r, raw, sum)
	case path == "/apps" && r.Method == http.MethodPost:
		return s.apps(w, raw)
	case path == "/system" && r.Method == http.MethodPost:
		return s.system(w, raw)
	case path == "/deregister" && r.Method == http.MethodPost:
		var d api.DeregisterRequest
		_ = json.Unmarshal(raw, &d)
		s.Deregisters = append(s.Deregisters, d)
		s.revoked[agentID] = true
		writeJSON(w, 200, map[string]any{"status": "revoked", "revoked_at": now})
		return 200, "revoked"
	}
	writeErr(w, 404, "not_found", "endpoint not found", nil)
	return 404, ""
}

func (s *Server) enroll(w http.ResponseWriter, req api.EnrollRequest) (int, string) {
	used, ok := s.tokens[req.Token]
	switch {
	case !ok:
		writeErr(w, 401, "token_invalid", "invalid token", nil)
		return 401, "token_invalid"
	case used:
		writeErr(w, 401, "token_used", "token already used", nil)
		return 401, "token_used"
	}
	if req.V != 1 || req.Host.MachineIDHash == "" || req.Agent.Version == "" {
		writeErr(w, 422, "validation_failed", "missing field", nil)
		return 422, "validation_failed"
	}
	s.tokens[req.Token] = true
	pub, _ := base64.StdEncoding.DecodeString(req.PublicKey)
	id := ulid.New(s.now())
	s.agents[id] = pub
	s.Enrolls = append(s.Enrolls, req)
	resp := map[string]any{
		"agent_id":        id,
		"key_fingerprint": identity.Fingerprint(pub),
		"server":          map[string]any{"name": req.Host.Hostname, "organization": map[string]any{"id": "01JD0K1M2N3P4Q5R6S7T8V9W0X", "name": "Example Agency"}},
		"intervals":       s.Intervals,
		"server_time":     s.now().Unix(),
	}
	writeJSON(w, 201, resp)
	return 201, "agent_id " + id
}

func (s *Server) heartbeat(w http.ResponseWriter, raw []byte) (int, string) {
	var hb api.HeartbeatRequest
	if json.Unmarshal(raw, &hb) != nil || hb.V != 1 || hb.Policy.Mode == "" || hb.ScanTargets.SHA256 == "" {
		writeErr(w, 422, "validation_failed", "heartbeat", nil)
		return 422, "validation_failed"
	}
	s.Heartbeat = append(s.Heartbeat, hb)
	var update json.RawMessage
	if s.Update != nil {
		update = s.Update()
	}
	if len(update) == 0 {
		update = json.RawMessage("null")
	}
	plan := json.RawMessage("null")
	if len(s.MetricsPlan) > 0 {
		var p struct {
			SHA256 string `json:"sha256"`
		}
		_ = json.Unmarshal(s.MetricsPlan, &p)
		if hb.Metrics.PlanSHA256 == nil || *hb.Metrics.PlanSHA256 != p.SHA256 {
			plan = s.MetricsPlan
		}
	}
	writeJSON(w, 200, map[string]any{
		"server_time": s.now().Unix(), "status": "online", "intervals": s.Intervals, "long_poll": map[string]any{"max_wait": 0},
		"pending_commands": len(s.queue), "commands_enabled": true, "send_scan_targets": false, "resend_reports": []string{}, "update": update,
		"metrics_plan": plan, "apps": s.AppsPlan, "system": s.SystemPlan, "realtime": s.Realtime,
	})
	last := "null"
	if hb.Agent.Update != nil && hb.Agent.Update.LastAttempt != nil {
		last = hb.Agent.Update.LastAttempt.Version + ":" + hb.Agent.Update.LastAttempt.Result
	}
	return 200, fmt.Sprintf("version=%s last_update=%s offered=%v policy=%s targets=%d items=%v pending=%d", hb.Agent.Version, last,
		string(update) != "null", hb.Policy.Mode, hb.ScanTargets.Count, hb.ScanTargets.Items != nil, len(s.queue))
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request, raw []byte, sum string) (int, string) {
	if r.Header.Get("Content-Encoding") != "gzip" {
		writeErr(w, 400, "unsupported_encoding", "gzip required", nil)
		return 400, "unsupported_encoding"
	}
	if len(raw) > 5<<20 {
		writeErr(w, 413, "payload_too_large", "5 MiB", nil)
		return 413, "payload_too_large"
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		writeErr(w, 400, "invalid_json", "cannot decompress gzip", nil)
		return 400, "invalid_json"
	}
	body, err := io.ReadAll(io.LimitReader(zr, 64<<20+1))
	if err != nil || len(body) > 64<<20 {
		writeErr(w, 413, "payload_too_large", "64 MiB", nil)
		return 413, "payload_too_large"
	}
	var b scanner.Batch
	if err := json.Unmarshal(body, &b); err != nil {
		writeErr(w, 400, "invalid_json", err.Error(), nil)
		return 400, "invalid_json"
	}
	if msg := validateBatch(b); msg != "" {
		writeErr(w, 422, "validation_failed", msg, nil)
		return 422, "validation_failed: " + msg
	}
	if prev, ok := s.batches[b.BatchID]; ok {
		if prev != sum {
			writeErr(w, 409, "batch_conflict", "different body", nil)
			return 409, "batch_conflict"
		}
		writeJSON(w, 200, map[string]any{"batch_id": b.BatchID, "status": "duplicate", "documents": len(b.Documents), "received_at": s.now().Unix()})
		return 200, "duplicate"
	}
	s.batches[b.BatchID] = sum
	s.Ingests = append(s.Ingests, Ingest{BatchID: b.BatchID, Body: body, Batch: b})
	writeJSON(w, 202, map[string]any{"batch_id": b.BatchID, "status": "accepted", "documents": len(b.Documents), "received_at": s.now().Unix()})
	kinds := []string{}
	for _, d := range b.Documents {
		k := d.Kind
		if d.ScanID != "" {
			k += ":" + d.ScanID
		}
		kinds = append(kinds, k)
	}
	return 202, fmt.Sprintf("batch %s %s", b.BatchID, strings.Join(kinds, ","))
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request, raw []byte, sum string) (int, string) {
	body := raw
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			writeErr(w, 400, "invalid_json", "cannot decompress gzip", nil)
			return 400, "invalid_json"
		}
		if body, err = io.ReadAll(io.LimitReader(zr, 8<<20+1)); err != nil || len(body) > 8<<20 {
			writeErr(w, 413, "payload_too_large", "8 MiB", nil)
			return 413, "payload_too_large"
		}
	}
	var b struct {
		V         int               `json:"v"`
		BatchID   string            `json:"batch_id"`
		CreatedAt int64             `json:"created_at"`
		Samples   []json.RawMessage `json:"samples"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		writeErr(w, 400, "invalid_json", err.Error(), nil)
		return 400, "invalid_json"
	}
	if b.V != 1 || !ulid.Valid(b.BatchID) || b.CreatedAt <= 0 || len(b.Samples) < 1 || len(b.Samples) > 360 {
		writeErr(w, 422, "validation_failed", "metrics batch", map[string]any{"fields": map[string][]string{"samples": {"The samples field is required."}}})
		return 422, "validation_failed"
	}
	if s.MetricsStatus != nil {
		if st := s.MetricsStatus(body); st != 0 {
			code := map[int]string{413: "payload_too_large", 422: "validation_failed", 503: "maintenance"}[st]
			writeErr(w, st, code, "test answer", nil)
			return st, code
		}
	}
	key := "metrics:" + b.BatchID
	if prev, ok := s.batches[key]; ok {
		if prev != sum {
			writeErr(w, 409, "batch_conflict", "different body", nil)
			return 409, "batch_conflict"
		}
		writeJSON(w, 200, map[string]any{"batch_id": b.BatchID, "status": "duplicate", "samples": len(b.Samples), "received_at": s.now().Unix()})
		return 200, "duplicate"
	}
	s.batches[key] = sum
	s.Metrics = append(s.Metrics, body)
	writeJSON(w, 202, map[string]any{"batch_id": b.BatchID, "status": "accepted", "samples": len(b.Samples), "received_at": s.now().Unix()})
	return 202, fmt.Sprintf("metrics %s samples=%d", b.BatchID, len(b.Samples))
}

func (s *Server) apps(w http.ResponseWriter, raw []byte) (int, string) {
	var p api.AppsSnapshot
	if len(raw) > 2<<20 {
		writeErr(w, 413, "payload_too_large", "2 MiB", nil)
		return 413, "payload_too_large"
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err == nil {
		err = json.NewDecoder(io.LimitReader(zr, 8<<20)).Decode(&p)
	}
	if err != nil {
		writeErr(w, 400, "invalid_json", err.Error(), nil)
		return 400, "invalid_json"
	}
	if p.V != 1 || !ulid.Valid(p.SnapshotID) || p.ObservedAt <= 0 || p.Apps == nil || len(p.Apps) > 200 {
		writeErr(w, 422, "validation_failed", "apps", nil)
		return 422, "validation_failed"
	}
	if s.AppsStatus != nil {
		if st := s.AppsStatus(p); st != 0 {
			code := map[int]string{413: "payload_too_large", 422: "validation_failed", 500: "internal_error"}[st]
			writeErr(w, st, code, "test answer", nil)
			return st, code
		}
	}
	s.AppsParts = append(s.AppsParts, p)
	writeJSON(w, 202, map[string]any{"snapshot_id": p.SnapshotID, "status": "accepted"})
	return 202, fmt.Sprintf("apps %s projects=%d last=%v", p.SnapshotID, len(p.Apps), p.Last)
}

func (s *Server) system(w http.ResponseWriter, raw []byte) (int, string) {
	var p api.SystemSnapshot
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err == nil {
		err = json.NewDecoder(io.LimitReader(zr, 8<<20)).Decode(&p)
	}
	if err != nil {
		writeErr(w, 400, "invalid_json", err.Error(), nil)
		return 400, "invalid_json"
	}
	if p.V != 1 || !ulid.Valid(p.SnapshotID) || p.ObservedAt <= 0 || len(p.Packages) == 0 || len(p.Packages) > system.MaxPackages {
		writeErr(w, 422, "validation_failed", "system", nil)
		return 422, "validation_failed"
	}
	if s.SystemStatus != nil {
		if st := s.SystemStatus(p); st != 0 {
			writeErr(w, st, map[int]string{422: "validation_failed", 500: "internal_error"}[st], "test answer", nil)
			return st, "test answer"
		}
	}
	s.Systems = append(s.Systems, p)
	writeJSON(w, 202, map[string]any{"snapshot_id": p.SnapshotID, "status": "accepted"})
	return 202, fmt.Sprintf("system %s packages=%d updates=%d", p.SnapshotID, len(p.Packages), p.Updates())
}

// SystemSnapshots returns a copy of the received inventories of the operating system.
func (s *Server) SystemSnapshots() []api.SystemSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]api.SystemSnapshot(nil), s.Systems...)
}

// SetSystemPlan changes SystemPlan while the server runs.
func (s *Server) SetSystemPlan(p *api.SystemPlan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.SystemPlan = p
}

// AppsSnapshot returns a copy of the received inventory parts.
func (s *Server) AppsSnapshot() []api.AppsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]api.AppsSnapshot(nil), s.AppsParts...)
}

// validateBatch checks document shape per protocol §7.2 (same rules as the API's synchronous validation).
func validateBatch(b scanner.Batch) string {
	if b.V != 1 || !ulid.Valid(b.BatchID) || b.CreatedAt <= 0 {
		return "v/batch_id/created_at"
	}
	if len(b.Documents) < 1 || len(b.Documents) > 100 {
		return "documents 1–100"
	}
	lists := 0
	for i, d := range b.Documents {
		switch d.Kind {
		case "list":
			lists++
			if i != 0 {
				return "list document must come first"
			}
			if _, err := scanner.ParseList(d.Output); err != nil {
				return "list: " + err.Error()
			}
		case "report":
			if d.Chunk == nil || d.Chunk.Count < 1 || d.Chunk.Index < 0 || d.Chunk.Index >= d.Chunk.Count {
				return "chunk"
			}
			if _, err := scanner.ParseReport(d.Output, d.ScanID); err != nil {
				return "report: " + err.Error()
			}
		default:
			return "kind"
		}
		if d.CollectedAt <= 0 {
			return "collected_at"
		}
	}
	if lists > 1 {
		return "at most one list"
	}
	return ""
}

// SignCommand builds an envelope signed with the test command key (development only; key from the protocol test vectors).
func SignCommand(seedHex, keyID string, payload map[string]any) api.CommandEnvelope {
	seed, _ := hex.DecodeString(seedHex)
	priv := ed25519.NewKeyFromSeed(seed)
	b, _ := json.Marshal(payload)
	sig := ed25519.Sign(priv, append([]byte("towerhound-command-v1\n"), b...))
	return api.CommandEnvelope{ID: payload["id"].(string), KeyID: keyID, Payload: base64.StdEncoding.EncodeToString(b), Sig: base64.StdEncoding.EncodeToString(sig)}
}

// TestCommandSeed is the command key seed from the protocol test vectors (keys.command, public).
const TestCommandSeed = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"

// SHA256 is a helper returning the hex SHA-256 digest.
func SHA256(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// The *Locked helpers are called from OnEvent (while the lock is held).

// AgentIDsLocked returns the enrolled agents.
func (s *Server) AgentIDsLocked() []string {
	var out []string
	for id := range s.agents {
		out = append(out, id)
	}
	return out
}

// QueueCommandLocked queues a command envelope.
func (s *Server) QueueCommandLocked(env api.CommandEnvelope) { s.queue = append(s.queue, env) }

// MetricsSnapshot returns a copy of the received metric batches (decompressed bodies).
func (s *Server) MetricsSnapshot() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.Metrics...)
}

// IngestsLocked returns the received batches.
func (s *Server) IngestsLocked() []Ingest { return s.Ingests }

// HeartbeatsLocked returns the received heartbeats.
func (s *Server) HeartbeatsLocked() []api.HeartbeatRequest { return s.Heartbeat }

// EnrollsLocked returns the received enroll requests.
func (s *Server) EnrollsLocked() []api.EnrollRequest { return s.Enrolls }

// ResultsLocked returns the received command results.
func (s *Server) ResultsLocked() map[string][]json.RawMessage { return s.Results }

// SetRealtime changes Realtime while the server runs.
func (s *Server) SetRealtime(p *api.RealtimePlan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Realtime = p
}

// SetAppsPlan changes AppsPlan while the server runs.
func (s *Server) SetAppsPlan(p *api.AppsPlan) {
	s.mu.Lock()
	s.AppsPlan = p
	s.mu.Unlock()
}
