//go:build !dev

package trust

// There are no production command keys yet: they will be added here once the command signing service (planned
// together with the command executor) is in place. With an empty set the agent rejects every command with
// unknown_key; this is the safe default.
var commandKeys = map[string]string{}

// Release signing keys (Ed25519 public keys, base64): a primary and an offline backup. Keep in sync with
// scripts/install.sh RELEASE_KEYS.
var releaseKeys = map[string]string{
	"rel-2026-a": "9HwbaqNcGdNzUrAl3hZceuYTV1m00UGcvWuX7HvG4VY=",
	"rel-2026-b": "Bu6fHno9AxEFhUKxDww3Xz5zSLscf0cwGUGCAYApGVI=",
}

// Dev reports whether this is a dev-tagged build (for status output and tests).
const Dev = false
