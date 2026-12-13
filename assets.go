// Package towerhoundagent holds repository files that are embedded into the agent binary.
package towerhoundagent

import _ "embed"

// SystemdUnit is init/towerhound-agent.service; `towerhound-agent service install` writes it.
//
//go:embed init/towerhound-agent.service
var SystemdUnit []byte
