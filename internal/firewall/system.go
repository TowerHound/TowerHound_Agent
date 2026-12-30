package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Support reasons (heartbeat firewall.reason).
const (
	ReasonUserMode    = "user_mode"
	ReasonNftMissing  = "nft_missing"
	ReasonOldKernel   = "kernel_too_old"
	ReasonNoNfTables  = "nf_tables_unavailable"
	ReasonNoSystemd   = "systemd_missing"
	MinKernelMajor    = 4
	MinKernelMinor    = 10
	nftCommandTimeout = 60 * time.Second
)

// ErrNoTable means the towerhound table does not exist.
var ErrNoTable = errors.New("table does not exist")

// NFT runs the nft tool.
type NFT interface {
	// Load runs the script as one transaction (nft -f).
	Load(ctx context.Context, script string) error
	// Fingerprint returns a digest of the table's input chain, or ErrNoTable.
	Fingerprint(ctx context.Context) (string, error)
	// Delete removes the table; no error if it does not exist.
	Delete(ctx context.Context) error
	// Version returns the nft version ("1.0.9"), or an error if nft cannot run.
	Version(ctx context.Context) (string, error)
	// Usable reports whether the kernel accepts nf_tables requests.
	Usable(ctx context.Context) error
	// ListApplies reports whether the table of the known bad addresses is there and its lease still runs.
	ListApplies(ctx context.Context) (bool, error)
}

// Exec is the NFT implementation that runs the nft binary.
type Exec struct{ Bin string }

// FindNft returns the path of the nft binary, or "".
func FindNft() string {
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (e Exec) run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, nftCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.Bin, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 2000 {
			msg = msg[:2000] + "…"
		}
		return out.Bytes(), fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, msg)
	}
	return out.Bytes(), nil
}

func (e Exec) Load(ctx context.Context, script string) error {
	_, err := e.run(ctx, script, "-f", "-")
	return err
}

func (e Exec) Fingerprint(ctx context.Context) (string, error) {
	// Only the input chain: listing the table, or every table, makes nft read all set elements from the kernel, which
	// takes about half a second with large country sets. The chain still shows a removed table and changed rules.
	out, err := e.run(ctx, "", "list", "chain", TableFamily, TableName, "input")
	if err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return "", ErrNoTable
		}
		return "", err
	}
	sum := sha256.Sum256(out)
	return hex.EncodeToString(sum[:]), nil
}

func (e Exec) Delete(ctx context.Context) error {
	// Creating it first makes the delete valid when the table is already gone (one transaction).
	return e.Load(ctx, fmt.Sprintf("table %s %s\ndelete table %s %s\n", TableFamily, TableName, TableFamily, TableName))
}

var nftVersion = regexp.MustCompile(`v(\d+\.\d+(?:\.\d+)*)`)

func (e Exec) Version(ctx context.Context) (string, error) {
	out, err := e.run(ctx, "", "--version")
	if err != nil {
		return "", err
	}
	if m := nftVersion.FindSubmatch(out); m != nil {
		return string(m[1]), nil
	}
	return strings.TrimSpace(string(out)), nil
}

func (e Exec) Usable(ctx context.Context) error {
	// Chains only (see Fingerprint): "list tables" would read every set element of every table.
	_, err := e.run(ctx, "", "list", "chains", TableFamily)
	return err
}

func (e Exec) ListApplies(ctx context.Context) (bool, error) {
	out, err := e.run(ctx, "", "list", "set", TableFamily, ListTableName, "lease")
	if err != nil {
		if strings.Contains(err.Error(), "No such file or directory") {
			return false, nil
		}
		return false, err
	}
	return leaseRuns(string(out)), nil
}

// leaseRuns reads "nft list set": without elements there is no "elements = {".
func leaseRuns(set string) bool { return strings.Contains(set, "elements = {") }

// KernelSupported reports whether the kernel release is at least MinKernelMajor.MinKernelMinor.
func KernelSupported(release string) bool {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if err1 != nil || err2 != nil {
		return false
	}
	return major > MinKernelMajor || (major == MinKernelMajor && minor >= MinKernelMinor)
}

// HostFirewall is a firewall or rule owner found on the host (protocol §17.5). TowerHound only reads these.
type HostFirewall struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

// Host firewall names.
const (
	HostPlesk     = "plesk_firewall"
	HostUFW       = "ufw"
	HostFirewalld = "firewalld"
	HostCSF       = "csf"
	HostFail2ban  = "fail2ban"
	HostDocker    = "docker"
)

// UnitActive reports whether a systemd unit is active; nil disables unit checks.
type UnitActive func(ctx context.Context, unit string) bool

// SystemctlActive runs `systemctl is-active --quiet unit`.
func SystemctlActive(ctx context.Context, unit string) bool {
	ctl := ""
	for _, p := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if _, err := os.Stat(p); err == nil {
			ctl = p
			break
		}
	}
	if ctl == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, ctl, "is-active", "--quiet", unit).Run() == nil
}

// DetectHostFirewalls lists the host firewalls that are installed; root is a fake root directory in tests.
func DetectHostFirewalls(ctx context.Context, root string, active UnitActive) []HostFirewall {
	exists := func(p string) bool { _, err := os.Stat(root + p); return err == nil }
	unit := func(u string) bool { return active != nil && active(ctx, u) }
	var out []HostFirewall
	for _, dir := range []string{"/usr/local/psa/var/modules/firewall", "/opt/psa/var/modules/firewall"} {
		if exists(dir) {
			// The extension keeps its active rule script here once rules have been applied.
			out = append(out, HostFirewall{HostPlesk, exists(dir + "/firewall-active.sh")})
			break
		}
	}
	if b, err := os.ReadFile(root + "/etc/ufw/ufw.conf"); err == nil {
		out = append(out, HostFirewall{HostUFW, regexp.MustCompile(`(?m)^\s*ENABLED\s*=\s*yes\s*$`).Match(b)})
	}
	if exists("/usr/sbin/firewalld") || exists("/etc/firewalld/firewalld.conf") {
		out = append(out, HostFirewall{HostFirewalld, unit("firewalld.service")})
	}
	if exists("/etc/csf/csf.conf") {
		out = append(out, HostFirewall{HostCSF, !exists("/etc/csf/csf.disable")})
	}
	if exists("/etc/fail2ban") {
		out = append(out, HostFirewall{HostFail2ban, unit("fail2ban.service")})
	}
	if exists("/usr/bin/dockerd") || exists("/usr/sbin/dockerd") {
		out = append(out, HostFirewall{HostDocker, unit("docker.service")})
	}
	return out
}

// BootID returns the kernel boot id; it changes on every boot.
func BootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

// SystemdTimer schedules the rollback guard as a transient systemd timer + service. Transient units do not belong
// to the agent's unit: the guard runs even if the agent was stopped, killed or crashed.
type SystemdTimer struct{}

// SystemdRun returns the path of systemd-run when systemd is the init system, or "".
func SystemdRun() string {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return ""
	}
	for _, p := range []string{"/usr/bin/systemd-run", "/bin/systemd-run"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func (SystemdTimer) ScheduleGuard(ctx context.Context, unit string, delay time.Duration, argv []string) error {
	run := SystemdRun()
	if run == "" {
		return errors.New("systemd-run not found")
	}
	args := []string{
		"--unit=" + unit,
		"--description=TowerHound firewall rollback guard",
		"--on-active=" + strconv.Itoa(int(delay.Round(time.Second).Seconds())) + "s",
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
