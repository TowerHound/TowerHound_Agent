//go:build engine

package engine

import _ "embed"

// Release builds embed the bundle fetched by scripts/fetch-engine.sh.
//
//go:embed bundle.tar.gz
var embedded []byte
