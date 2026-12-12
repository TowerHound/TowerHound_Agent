//go:build !dev

package trust

// There are no production keys yet: they will be added here once the command signing service (planned together
// with the command executor) and the release key (planned together with the installer and self-update) are in
// place. With an empty set the agent rejects every command with unknown_key; this is the safe default.
var commandKeys = map[string]string{}

var releaseKeys = map[string]string{}

// Dev reports whether this is a dev-tagged build (for status output and tests).
const Dev = false
