// Package command verifies the signed command envelope received from the API and maps it to an
// allow-listed action (protocol §6). This version does NOT execute commands: the verification
// order, allow list, argument and path checks and the argv builder are in place; the executor
// (internal/executor) is not implemented yet (planned: command executor).
package command

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// SignedPrefix is the domain-separation prefix (protocol §6.1).
const SignedPrefix = "towerhound-command-v1\n"

// Rejection codes from protocol §6.6.
const (
	CodeUnknownKey         = "unknown_key"
	CodeBadSignature       = "bad_signature"
	CodeInvalidEnvelope    = "invalid_envelope"
	CodeWrongAgent         = "wrong_agent"
	CodeExpired            = "expired"
	CodeNotYetValid        = "not_yet_valid"
	CodeUnknownAction      = "unknown_action"
	CodePolicyDenied       = "policy_denied"
	CodeInvalidArgs        = "invalid_args"
	CodePathNotAllowed     = "path_not_allowed"
	CodeScannerUnavailable = "scanner_unavailable"
	CodeExecError          = "exec_error"
	CodeAgentRestarted     = "agent_restarted"
)

// Rejection is the reason a command was not executed.
type Rejection struct {
	Code    string
	Message string
}

func (r *Rejection) Error() string { return r.Code + ": " + r.Message }

// APIError returns the error field of the result body.
func (r *Rejection) APIError() *api.CommandError {
	return &api.CommandError{Code: r.Code, Message: r.Message}
}

func reject(code, format string, a ...any) *Rejection {
	return &Rejection{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Payload is the decoded form of the signed payload.
type Payload struct {
	V           int             `json:"v"`
	ID          string          `json:"id"`
	AgentID     string          `json:"agent_id"`
	Action      string          `json:"action"`
	Args        json.RawMessage `json:"args"`
	IssuedAt    int64           `json:"issued_at"`
	ExpiresAt   int64           `json:"expires_at"`
	RequestedBy *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"requested_by"`
}

// MaxLifetime is the upper bound for expires_at - issued_at.
const MaxLifetime = 3600

// VerifyEnvelope implements protocol §6.2 steps 1-5: key, signature, envelope, target agent, time window.
// now is the offset-corrected clock (§3.4). Step 6 (redelivery) is handled by the agent using local state.
func VerifyEnvelope(env *api.CommandEnvelope, keys trust.KeySet, agentID string, now time.Time) (*Payload, *Rejection) {
	// 1. key_id must be one of the embedded keys.
	pub, ok := keys[env.KeyID]
	if !ok {
		return nil, reject(CodeUnknownKey, "key_id %q is not known to this agent", env.KeyID)
	}
	// 2. signature over "towerhound-command-v1\n" || payload bytes.
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, reject(CodeInvalidEnvelope, "payload is not valid base64")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, reject(CodeBadSignature, "invalid signature format")
	}
	msg := append([]byte(SignedPrefix), payload...)
	if !ed25519.Verify(pub, msg, sig) {
		return nil, reject(CodeBadSignature, "signature verification failed (key_id %s)", env.KeyID)
	}
	// 3. payload JSON, v == 1, matching id. Once the signature is verified, only the payload is trusted.
	var p Payload
	dec := json.NewDecoder(bytes.NewReader(payload))
	if err := dec.Decode(&p); err != nil {
		return nil, reject(CodeInvalidEnvelope, "could not decode payload JSON")
	}
	if p.V != 1 || !ulid.Valid(p.ID) || p.ID != env.ID || p.Action == "" || len(p.Args) == 0 {
		return nil, reject(CodeInvalidEnvelope, "invalid payload v/id/action/args")
	}
	// 4. target agent.
	if p.AgentID != agentID {
		return nil, reject(CodeWrongAgent, "command is addressed to another agent (%s)", p.AgentID)
	}
	// 5. time window.
	n := now.Unix()
	if p.ExpiresAt-p.IssuedAt > MaxLifetime || p.ExpiresAt < p.IssuedAt {
		return nil, reject(CodeExpired, "lifetime is %d s (max %d)", p.ExpiresAt-p.IssuedAt, MaxLifetime)
	}
	if n < p.IssuedAt-300 {
		return nil, reject(CodeNotYetValid, "issued_at %d, clock %d", p.IssuedAt, n)
	}
	if n > p.ExpiresAt {
		return nil, reject(CodeExpired, "expires_at %d has passed (clock %d)", p.ExpiresAt, n)
	}
	return &p, nil
}
