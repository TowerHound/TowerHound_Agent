// Package trust holds the public keys embedded in the agent binary (agent protocol §9).
// Command and release keys do not come from the API: even a compromised API cannot distribute its own key to the fleet.
package trust

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// KeySet maps key_id → Ed25519 public key.
type KeySet map[string]ed25519.PublicKey

func mustKeys(m map[string]string) KeySet {
	ks := KeySet{}
	for id, b64 := range m {
		k, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(k) != ed25519.PublicKeySize {
			panic(fmt.Sprintf("trust: %s is an invalid public key", id))
		}
		ks[id] = ed25519.PublicKey(k)
	}
	return ks
}

// CommandKeys are the command envelope signing keys (current + next).
var CommandKeys = mustKeys(commandKeys)

// ReleaseKeys are the release manifest keys (primary + backup); used by the planned self-update.
var ReleaseKeys = mustKeys(releaseKeys)

// ListKeys sign the list of known bad addresses (protocol §21).
var ListKeys = mustKeys(listKeys)
