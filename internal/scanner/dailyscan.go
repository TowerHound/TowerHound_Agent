package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

const (
	// The first line is how the block of an earlier version is found.
	dailyBegin = "# BEGIN TowerHound: the daily scan runs behind the sites (written by the agent; do not edit)\n"
	dailyEnd   = "# END TowerHound\n"
)

// dailyRetention is shell code for the engine's daily job. After this file, the job deletes everything older than some
// weeks, in the quarantine as well, where a file has to stay until somebody decides about it. So the old reports and
// temporary files are deleted here, with the number of days the server has set, and nothing is old enough for the job
// itself any more. It works without the agent: a file is not lost because the agent is stopped. Reports that are still
// needed are never old, see command.Executor.KeepReports.
const dailyRetention = `if [ -n "${find:-}" ] && [ -n "${varlibpath:-}" ]; then
	for th_dir in "${tmpdir:-}" "$varlibpath/sess" "$varlibpath/pub"; do
		[ ! -d "$th_dir" ] || $find "$th_dir" -type f ! -path '*/quar/*' -mtime "+${cron_prune_days:-21}" -delete 2>/dev/null
	done
fi
cron_prune_days=36500
`

// dailyPriority is shell code for the engine's daily job, which reads it before it starts its scan; the scan inherits both
// settings. The scope is the same as that of scans the agent starts. Where systemd is missing or too old for it, the lower
// priority remains.
const dailyPriority = `renice -n 19 -p $$ >/dev/null 2>&1
busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager \
	StartTransientUnit 'ssa(sv)a(sa(sv))' "towerhound-daily-scan-$$.scope" fail 5 \
	PIDs au 1 $$ CPUWeight t 10 IOWeight t 10 CollectMode s inactive-or-failed \
	Description s "TowerHound daily scan" 0 >/dev/null 2>&1
`

const dailyBlock = dailyBegin + dailyRetention + dailyPriority + dailyEnd

// SetUpDailyJob makes the daily job of a system install leave the quarantine alone and gives its scan the priority of the
// scans the agent starts. It writes to the file the engine keeps for settings of this job; lines of others in it stay as
// they are. The block is always the last one: what it sets must hold. Nothing is done while the engine is not installed.
// Reports whether the file was changed.
func (m Engine) SetUpDailyJob() (bool, error) {
	files, err := filepath.Glob(filepath.Join(m.dir(), "cron", "conf.*.cron"))
	if err != nil || len(files) != 1 {
		if err == nil && m.Available() {
			err = errors.New("the scanner engine has no file for the settings of its daily job")
		}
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
	if text += dailyBlock; text == old {
		return false, nil
	}
	st, err := os.Stat(files[0])
	if err != nil {
		return false, err
	}
	return true, fsutil.WriteFileAtomic(files[0], []byte(text), st.Mode().Perm())
}
