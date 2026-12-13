//go:build !engine

package engine

// Builds without the engine tag carry no bundle; `scanner ensure --bundle FILE` can still be used.
var embedded []byte
