//go:build !dev

package trust

// Command signing keys (Ed25519 public keys, base64). cmd-2026-a is the key the signing service uses; the private
// key never leaves the signing host. A command signed with any other key id is rejected with unknown_key.
var commandKeys = map[string]string{
	"cmd-2026-a": "gQg+Z2MPsHRkLTItjbwy8H9hdi94PSmdRbkyssutY1w=",
}

// Release signing keys (Ed25519 public keys, base64): a primary and an offline backup. Keep in sync with
// scripts/install.sh RELEASE_KEYS.
var releaseKeys = map[string]string{
	"rel-2026-a": "9HwbaqNcGdNzUrAl3hZceuYTV1m00UGcvWuX7HvG4VY=",
	"rel-2026-b": "Bu6fHno9AxEFhUKxDww3Xz5zSLscf0cwGUGCAYApGVI=",
}

// Dev reports whether this is a dev-tagged build (for status output and tests).
const Dev = false
