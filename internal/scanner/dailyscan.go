package scanner

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

const (
	dailyBegin = "# BEGIN TowerHound: the daily scan runs behind the sites (written by the agent; do not edit)\n"
	dailyEnd   = "# END TowerHound\n"
)

// dailyPriority is shell code for the engine's daily job, which reads it before it starts its scan; the scan inherits both
// settings. The scope is the same as that of scans the agent starts. Where systemd is missing or too old for it, the lower
// priority remains.
const dailyPriority = dailyBegin + `renice -n 19 -p $$ >/dev/null 2>&1
busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager \
	StartTransientUnit 'ssa(sv)a(sa(sv))' "towerhound-daily-scan-$$.scope" fail 5 \
	PIDs au 1 $$ CPUWeight t 10 IOWeight t 10 CollectMode s inactive-or-failed \
	Description s "TowerHound daily scan" 0 >/dev/null 2>&1
` + dailyEnd

// LowerDailyScan gives the daily scan of a system install the priority of the scans the agent starts. It writes to the file
// the engine keeps for settings of its daily job; lines of others in it stay as they are. Nothing is done if the engine has
// no such file. Reports whether the file was changed.
func (m Engine) LowerDailyScan() (bool, error) {
	files, err := filepath.Glob(filepath.Join(m.dir(), "cron", "conf.*.cron"))
	if err != nil || len(files) != 1 {
		return false, err
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		return false, err
	}
	old := string(b)
	text := old
	if i := strings.Index(text, dailyBegin); i >= 0 {
		if n := strings.Index(text[i:], dailyEnd); n >= 0 {
			text = text[:i] + text[i+n+len(dailyEnd):]
		}
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	if text += dailyPriority; text == old {
		return false, nil
	}
	st, err := os.Stat(files[0])
	if err != nil {
		return false, err
	}
	return true, fsutil.WriteFileAtomic(files[0], []byte(text), st.Mode().Perm())
}
