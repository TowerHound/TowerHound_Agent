package update

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Pending is an installed update that has not yet proved itself with a successful heartbeat.
type Pending struct {
	Version     string `json:"version"`
	FromVersion string `json:"from_version"`
	InstalledAt int64  `json:"installed_at"`
	GuardUnit   string `json:"guard_unit,omitempty"`
}

// Offer remembers how an offered envelope was handled so the same offer is not retried on every heartbeat.
type Offer struct {
	Digest  string `json:"digest"`
	RetryAt int64  `json:"retry_at"` // 0: never retry this exact envelope
}

// Failure is a version that was rolled back.
type Failure struct {
	Count int   `json:"count"`
	At    int64 `json:"at"`
}

// State is /var/lib/towerhound/update.json.
type State struct {
	Pending     *Pending            `json:"pending,omitempty"`
	LastAttempt *api.UpdateAttempt  `json:"last_attempt,omitempty"`
	LastOffer   *Offer              `json:"last_offer,omitempty"`
	RolledBack  map[string]*Failure `json:"rolled_back,omitempty"`
}

func stateFile(dir string) string { return filepath.Join(dir, "update.json") }
func lockFile(dir string) string  { return filepath.Join(dir, "update.lock") }

// RevokedKeysFile lists release key IDs revoked by a manifest signed with another key (§8.3 step 6).
func RevokedKeysFile(dir string) string { return filepath.Join(dir, "revoked-keys") }

// withState runs fn under an exclusive file lock shared by the running agent and the update guard (a separate
// process), and writes the state back if fn returns true.
func withState(dir string, fn func(*State) bool) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(lockFile(dir), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	var st State
	b, err := os.ReadFile(stateFile(dir))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		if json.Unmarshal(b, &st) != nil {
			st = State{} // a corrupt file only loses update bookkeeping
		}
	}
	if !fn(&st) {
		return nil
	}
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(stateFile(dir), append(out, '\n'), 0o600)
}

// ReadState returns the current state (for `status`).
func ReadState(dir string) State {
	var st State
	if b, err := os.ReadFile(stateFile(dir)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

// RevokedKeys returns the release keys a signed manifest has revoked.
func RevokedKeys(dir string) map[string]bool { return readRevoked(dir) }

func readRevoked(dir string) map[string]bool {
	out := map[string]bool{}
	b, err := os.ReadFile(RevokedKeysFile(dir))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out[line] = true
		}
	}
	return out
}
