package agent

import (
	"os"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/config"
)

// The tests run as an ordinary user; unless a test says otherwise they exercise a system (root) install.
func TestMain(m *testing.M) {
	config.UserMode = func() bool { return false }
	os.Exit(m.Run())
}
