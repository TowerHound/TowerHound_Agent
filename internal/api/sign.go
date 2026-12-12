package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
)

// Protocol §3.1 headers.
const (
	HeaderAgent     = "X-TH-Agent"
	HeaderTimestamp = "X-TH-Timestamp"
	HeaderNonce     = "X-TH-Nonce"
	HeaderBodyHash  = "X-TH-Content-SHA256"
	HeaderSignature = "X-TH-Signature"

	canonicalPrefix = "TH-AGENT-REQ-V1"
)

// Signer is the key that signs the canonical string (implemented by identity.Key).
type Signer interface {
	Sign(msg []byte) []byte
}

// CanonicalString builds the seven-line string from protocol §3.2 (no trailing newline).
func CanonicalString(method, requestTarget, agentID, timestamp, nonce, bodySHA256 string) string {
	return strings.Join([]string{canonicalPrefix, strings.ToUpper(method), requestTarget, agentID, timestamp, nonce, bodySHA256}, "\n")
}

// BodySHA256 is the lowercase hex digest of the bytes on the wire (the compressed form if gzipped).
func BodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// NewNonce returns 16 random bytes as 32 lowercase hex characters.
func NewNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("api: crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// SignedHeaders produces the signature headers for a request. If agentID is empty (enroll), X-TH-Agent is omitted.
func SignedHeaders(s Signer, method, requestTarget, agentID string, ts int64, nonce string, body []byte) map[string]string {
	tsStr := strconv.FormatInt(ts, 10)
	sum := BodySHA256(body)
	sig := s.Sign([]byte(CanonicalString(method, requestTarget, agentID, tsStr, nonce, sum)))
	h := map[string]string{
		HeaderTimestamp: tsStr,
		HeaderNonce:     nonce,
		HeaderBodyHash:  sum,
		HeaderSignature: base64.StdEncoding.EncodeToString(sig),
	}
	if agentID != "" {
		h[HeaderAgent] = agentID
	}
	return h
}
