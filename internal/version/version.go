// Package version holds the version information set at build time via -ldflags.
package version

import (
	"fmt"
	"runtime"
)

// Version is a semver string; release builds set it with -ldflags "-X github.com/TowerHound/TowerHound_Agent/internal/version.Version=0.1.0".
var Version = "0.1.0-dev"

// UserAgent returns the format defined by the agent protocol: towerhound-agent/<version> (linux; <amd64|arm64>).
func UserAgent() string {
	return fmt.Sprintf("towerhound-agent/%s (linux; %s)", Version, runtime.GOARCH)
}
