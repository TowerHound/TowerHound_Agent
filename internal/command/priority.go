package command

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/TowerHound/TowerHound_Agent/internal/policy"
)

// scanNice is the CPU priority of background scans. It is the lowest one; the kernel derives the lowest best-effort disk
// priority from it.
const scanNice = 19

// Background reports whether an action starts a scan that goes on in the background. Such a scan reads every file of the
// sites with several workers at once, so it runs behind everything else on the server. The other actions are short and
// somebody waits for them: they keep the normal priority.
func Background(action string) bool {
	return action == policy.ScanAll || action == policy.ScanRecent
}

// niceArgv starts argv with the lowest priority. The engine lowers the priority of its helper programs only, not of its
// workers; those inherit it from here.
func niceArgv(argv []string) []string {
	for _, bin := range []string{"/usr/bin/nice", "/bin/nice"} {
		if _, err := os.Stat(bin); err == nil {
			return append([]string{bin, "-n", strconv.Itoa(scanNice)}, argv...)
		}
	}
	return argv
}

// startBackground starts cmd in a session of its own. Where no CPU controller is in use, the kernel shares the CPU among
// sessions first and nice values count only within one: the session as a whole gets the low priority too. The file is
// missing where the kernel does not group by session; nothing is lost then, nice values count on their own.
func startBackground(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // also a process group of its own
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = os.WriteFile("/proc/"+strconv.Itoa(cmd.Process.Pid)+"/autogroup", []byte(strconv.Itoa(scanNice)), 0)
	return nil
}
