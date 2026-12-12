// Package identity generates, stores and loads the agent's Ed25519 key pair (agent.key).
// File contents: standard base64 of the 32-byte seed + "\n", mode 0600 (protocol §5.1).
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Key is the agent's private key.
type Key struct {
	priv ed25519.PrivateKey
}

// Generate creates a new key.
func Generate() (*Key, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return FromSeed(seed)
}

// FromSeed builds a key from a 32-byte seed (also used for test vectors).
func FromSeed(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("identity: seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	return &Key{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Load reads the key from a file. It refuses the file if it is readable by anyone other than root.
func Load(path string) (*Key, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("identity: %s has mode %o; must be 0600", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("identity: cannot decode %s: %w", path, err)
	}
	return FromSeed(seed)
}

// Save writes the key atomically with mode 0600.
func (k *Key) Save(path string) error {
	data := base64.StdEncoding.EncodeToString(k.priv.Seed()) + "\n"
	return fsutil.WriteFileAtomic(path, []byte(data), 0o600)
}

// PublicKey returns the raw 32-byte public key.
func (k *Key) PublicKey() ed25519.PublicKey { return k.priv.Public().(ed25519.PublicKey) }

// PublicKeyBase64 returns the public_key field of the enroll body.
func (k *Key) PublicKeyBase64() string { return base64.StdEncoding.EncodeToString(k.PublicKey()) }

// Fingerprint returns "sha256:" + hex(sha256(public key)); the dashboard shows the same value.
func (k *Key) Fingerprint() string { return Fingerprint(k.PublicKey()) }

// Sign signs the message.
func (k *Key) Sign(msg []byte) []byte { return ed25519.Sign(k.priv, msg) }

// Fingerprint returns the fingerprint of the given public key.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}
