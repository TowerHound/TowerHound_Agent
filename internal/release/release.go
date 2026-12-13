// Package release implements the signed release manifest of agent protocol §8: the manifest format, its
// signature (Ed25519 over "towerhound-release-v1\n" || manifest bytes) and the checks the agent runs before it
// trusts any field (§8.3 steps 1–4). Downloading and installing is the job of internal/update.
package release

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"runtime"
	"strings"

	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

// SignedPrefix is the domain separator in front of the signed manifest bytes.
const SignedPrefix = "towerhound-release-v1\n"

// Product is the only product name the agent accepts.
const Product = "towerhound-agent"

// MaxArtifactSize bounds a download even if a signed manifest claims more.
const MaxArtifactSize = 256 << 20

// Artifact is one downloadable binary.
type Artifact struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is the signed release description (§8.1). The field order is the order of the JSON encoding.
type Manifest struct {
	V              int                 `json:"v"`
	Product        string              `json:"product"`
	Version        string              `json:"version"`
	Channel        string              `json:"channel"`
	ReleasedAt     int64               `json:"released_at"`
	ScannerVersion string              `json:"scanner_version"`
	MinFromVersion string              `json:"min_from_version"`
	Artifacts      map[string]Artifact `json:"artifacts"`
	RevokeKeyIDs   []string            `json:"revoke_key_ids"`
}

// Envelope carries a manifest and its signature (§8.2). The API returns it as heartbeat `update`; the same
// object is published as release.json next to the binaries and read by the installer.
type Envelope struct {
	Version     string `json:"version,omitempty"` // convenience only; decisions use the signed manifest
	KeyID       string `json:"key_id"`
	Manifest    string `json:"manifest"`     // base64 of the manifest bytes
	ManifestSig string `json:"manifest_sig"` // base64 of the 64-byte signature
}

// Platform is this binary's artifact key ("linux-amd64", "linux-arm64").
func Platform() string { return runtime.GOOS + "-" + runtime.GOARCH }

// Encode returns the canonical manifest bytes (compact JSON, struct field order, map keys sorted).
func Encode(m Manifest) ([]byte, error) {
	if m.RevokeKeyIDs == nil {
		m.RevokeKeyIDs = []string{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SignedMessage returns the exact bytes covered by the signature.
func SignedMessage(manifest []byte) []byte {
	return append([]byte(SignedPrefix), manifest...)
}

// Seal signs manifest bytes with priv and returns the envelope.
func Seal(priv ed25519.PrivateKey, keyID string, manifest []byte) (Envelope, error) {
	var m Manifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		return Envelope{}, fmt.Errorf("manifest is not valid JSON: %w", err)
	}
	return Envelope{
		Version: m.Version, KeyID: keyID,
		Manifest:    base64.StdEncoding.EncodeToString(manifest),
		ManifestSig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, SignedMessage(manifest))),
	}, nil
}

// Error is a verification failure; it is reported in the heartbeat as last_attempt.error.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func fail(format string, args ...any) error { return &Error{fmt.Sprintf(format, args...)} }

// IsVerifyError reports whether err came from Verify.
func IsVerifyError(err error) bool {
	var e *Error
	return errors.As(err, &e)
}

// Verify checks the envelope against the embedded release keys and the local revocation list and returns the
// manifest (§8.3 steps 1–2 plus the structural part of steps 3–4). Version ordering against the running binary
// is left to the caller.
func Verify(env Envelope, keys trust.KeySet, revoked map[string]bool) (*Manifest, []byte, error) {
	pub, ok := keys[env.KeyID]
	if !ok {
		return nil, nil, fail("release key %q is not embedded in this agent", env.KeyID)
	}
	if revoked[env.KeyID] {
		return nil, nil, fail("release key %q has been revoked", env.KeyID)
	}
	body, err := base64.StdEncoding.DecodeString(env.Manifest)
	if err != nil || len(body) == 0 {
		return nil, nil, fail("manifest is not valid base64")
	}
	sig, err := base64.StdEncoding.DecodeString(env.ManifestSig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, fail("manifest signature is malformed")
	}
	if !ed25519.Verify(pub, SignedMessage(body), sig) {
		return nil, nil, fail("manifest signature does not verify with release key %q", env.KeyID)
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, nil, fail("signed manifest is not valid JSON: %v", err)
	}
	if m.V != 1 || m.Product != Product {
		return nil, nil, fail("signed manifest is for %q v%d, not %s v1", m.Product, m.V, Product)
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return nil, nil, fail("signed manifest version %q: %v", m.Version, err)
	}
	if m.MinFromVersion != "" {
		if _, err := ParseVersion(m.MinFromVersion); err != nil {
			return nil, nil, fail("signed manifest min_from_version %q: %v", m.MinFromVersion, err)
		}
	}
	for p, a := range m.Artifacts {
		if err := checkArtifact(a); err != nil {
			return nil, nil, fail("artifact %s: %v", p, err)
		}
	}
	return &m, body, nil
}

func checkArtifact(a Artifact) error {
	u, err := url.Parse(a.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("url %q is not an https URL", a.URL)
	}
	if b, err := hex.DecodeString(a.SHA256); err != nil || len(b) != 32 || strings.ToLower(a.SHA256) != a.SHA256 {
		return fmt.Errorf("sha256 %q is not 64 lowercase hex digits", a.SHA256)
	}
	if a.Size <= 0 || a.Size > MaxArtifactSize {
		return fmt.Errorf("size %d is out of range", a.Size)
	}
	return nil
}
