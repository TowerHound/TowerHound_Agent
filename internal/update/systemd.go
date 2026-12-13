package update

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Systemd is the Service implementation for hosts running systemd.
type Systemd struct{}

func findBin(names ...string) string {
	for _, n := range names {
		if _, err := os.Stat(n); err == nil {
			return n
		}
	}
	return ""
}

// Managed: systemd sets INVOCATION_ID for every service process.
func (Systemd) Managed() bool {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false
	}
	return os.Getenv("INVOCATION_ID") != "" && findBin("/usr/bin/systemd-run", "/bin/systemd-run") != ""
}

// ScheduleGuard starts a transient timer + service. Transient units do not belong to the agent's unit, so the
// guard survives the agent's restart; it is not subject to the agent's sandbox (it must write /usr/local/bin).
func (Systemd) ScheduleGuard(ctx context.Context, unit string, delay time.Duration, argv []string) error {
	run := findBin("/usr/bin/systemd-run", "/bin/systemd-run")
	if run == "" {
		return fmt.Errorf("systemd-run not found")
	}
	args := []string{
		"--unit=" + unit,
		"--description=TowerHound agent update guard",
		"--on-active=" + strconv.Itoa(int(delay.Seconds())) + "s",
		"--timer-property=AccuracySec=1s",
		"--collect",
		"--",
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, run, append(args, argv...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Restart restarts the agent service (clearing a start-limit failure first).
func (Systemd) Restart(ctx context.Context) error {
	ctl := findBin("/usr/bin/systemctl", "/bin/systemctl")
	if ctl == "" {
		return fmt.Errorf("systemctl not found")
	}
	_ = exec.CommandContext(ctx, ctl, "reset-failed", ServiceUnit).Run()
	if out, err := exec.CommandContext(ctx, ctl, "restart", ServiceUnit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
