//go:build dev

package trust

// `-tags dev` builds only: the keys from the agent protocol test vectors
// (test-vectors.json keys.command / keys.release).
// Their private keys are public; the production binary does not include this file.
var commandKeys = map[string]string{
	"cmd-test-1": "Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc=",
}

var releaseKeys = map[string]string{
	"rel-test-1": "JUO5L/EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0=",
}

var listKeys = map[string]string{
	"rules-test-1": "JUO5L/EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0=",
}

// Dev reports whether this is a dev-tagged build.
const Dev = true
