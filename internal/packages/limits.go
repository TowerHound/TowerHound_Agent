package packages

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Changes of projects in 24 hours. These numbers are in the program on purpose: whoever can sign commands must not be able to
// raise them. Putting the earlier packages back because a site stopped working is not counted and never refused.
const (
	dailyServer  = 20
	dailyProject = 5
	dailyTime    = 24 * time.Hour
)

// taken is one change that was started.
type taken struct {
	At   int64  `json:"at"`
	ID   string `json:"id"`
	Path string `json:"path"`
}

// take counts a change, or refuses it. The clock is the one of this server and not the one of the API. A count that cannot be
// read or stored is a count that is full: otherwise a full disk would take the limit away.
func take(file string, id, path string, now time.Time) *Error {
	var all []taken
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &all)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return fail(CodeDailyLimit, "the number of updates of the last 24 hours cannot be read on this server")
	}
	var keep []taken
	project := 0
	for _, t := range all {
		if t.ID == id {
			return fail(CodeDailyLimit, "this update was started before")
		}
		// One from the future stays until its time has passed: turning the clock back must not free it.
		if now.Sub(time.Unix(t.At, 0)) >= dailyTime {
			continue
		}
		keep = append(keep, t)
		if t.Path == path {
			project++
		}
	}
	if len(keep) >= dailyServer {
		return fail(CodeDailyLimit, "%d updates were made on this server in the last 24 hours, which is the limit", dailyServer)
	}
	if project >= dailyProject {
		return fail(CodeDailyLimit, "%d updates were made in this project in the last 24 hours, which is the limit", dailyProject)
	}
	b, err = json.Marshal(append(keep, taken{At: now.Unix(), ID: id, Path: path}))
	if err == nil {
		err = os.MkdirAll(filepath.Dir(file), 0o700)
	}
	if err == nil {
		err = fsutil.WriteFileAtomic(file, b, 0o600)
	}
	if err != nil {
		return fail(CodeDailyLimit, "the number of updates of the last 24 hours cannot be stored on this server")
	}
	return nil
}
