package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// Protocol §4.2 error codes (those that affect agent behavior).
const (
	CodeMissingSignatureHeaders  = "missing_signature_headers"
	CodeContentHashMismatch      = "content_hash_mismatch"
	CodeInvalidJSON              = "invalid_json"
	CodeUnsupportedEncoding      = "unsupported_encoding"
	CodeClockSkew                = "clock_skew"
	CodeUnknownAgent             = "unknown_agent"
	CodeBadSignature             = "bad_signature"
	CodeReplayedRequest          = "replayed_request"
	CodeAgentRevoked             = "agent_revoked"
	CodeTokenInvalid             = "token_invalid"
	CodeTokenExpired             = "token_expired"
	CodeTokenUsed                = "token_used"
	CodeServerQuotaExceeded      = "server_quota_exceeded"
	CodeOrganizationSuspended    = "organization_suspended"
	CodeNotFound                 = "not_found"
	CodeAlreadyEnrolled          = "already_enrolled"
	CodeBatchConflict            = "batch_conflict"
	CodeResultConflict           = "result_conflict"
	CodePayloadTooLarge          = "payload_too_large"
	CodeUnsupportedMediaType     = "unsupported_media_type"
	CodeValidationFailed         = "validation_failed"
	CodeUnsupportedScannerSchema = "unsupported_scanner_schema"
	CodeAgentUpgradeRequired     = "agent_upgrade_required"
	CodeRateLimited              = "rate_limited"
	CodeInternalError            = "internal_error"
	CodeMaintenance              = "maintenance"
)

// Error is a 4xx/5xx API response. An empty Code means the body was not in protocol format (e.g. a 502 from an intermediary).
type Error struct {
	HTTPStatus     int                 `json:"-"`
	Code           string              `json:"code"`
	Message        string              `json:"message"`
	Retryable      bool                `json:"retryable"`
	ServerTime     int64               `json:"server_time,omitempty"`
	RetryAfterSec  int64               `json:"retry_after,omitempty"`
	MinVersion     string              `json:"min_version,omitempty"`
	Fields         map[string][]string `json:"fields,omitempty"`
	ExistingServer *struct {
		Name string `json:"name"`
	} `json:"existing_server,omitempty"`

	retryAfterHeader time.Duration
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("api: HTTP %d", e.HTTPStatus)
	}
	return fmt.Sprintf("api: HTTP %d %s: %s", e.HTTPStatus, e.Code, e.Message)
}

// RetryAfter returns the Retry-After header or the retry_after body field; 0 if neither is set.
func (e *Error) RetryAfter() time.Duration {
	if e.retryAfterHeader > 0 {
		return e.retryAfterHeader
	}
	return time.Duration(e.RetryAfterSec) * time.Second
}

func parseError(status int, h http.Header, body []byte) *Error {
	var env struct {
		Error *Error `json:"error"`
	}
	e := &Error{}
	if json.Unmarshal(body, &env) == nil && env.Error != nil {
		e = env.Error
	}
	e.HTTPStatus = status
	if v := h.Get("Retry-After"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			e.retryAfterHeader = time.Duration(n) * time.Second
		}
	}
	return e
}

// AsError returns err as an *Error if it is one.
func AsError(err error) (*Error, bool) {
	e, ok := err.(*Error)
	return e, ok
}

// IsCode reports whether err is an *Error with the given protocol code.
func IsCode(err error, code string) bool {
	e, ok := AsError(err)
	return ok && e.Code == code
}
