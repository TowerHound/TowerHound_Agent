// Package engine installs, upgrades, configures and removes the scanner engine from the bundle that release builds
// embed (build tag `engine`, see engine.lock).
//
// The bundle is a gzip tar archive with an executable `setup` at its root; the agent only knows this contract:
//
//	setup ensure [--no-upgrade] [--refresh] [--set key=value]...
//	setup remove --quarantine-backup DIR
//
//	setup ensure|remove --prefix DIR ...    (non-root: install into DIR for the current user only)
//
// A user install (--prefix) marks DIR as its own, see InstalledByBundle.
//
// setup writes progress to stderr and a single JSON object as the last line of stdout. Exit code 3 from ensure means
// the installed engine is older than the bundled minimum and --no-upgrade was given.
package engine

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

//go:embed engine.lock
var lockFile string

// Lock is the pinned bundle (engine.lock).
type Lock struct {
	Name    string // file name of the bundle
	Version string // minimum engine version the bundle installs
	SHA256  string // hex SHA-256 of the bundle file
}

// Pinned returns the bundle pinned in engine.lock.
func Pinned() Lock {
	var l Lock
	for _, line := range strings.Split(lockFile, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		switch k {
		case "name":
			l.Name = v
		case "version":
			l.Version = v
		case "sha256":
			l.SHA256 = v
		}
	}
	return l
}

// Embedded reports whether this binary carries the bundle.
func Embedded() bool { return len(embedded) > 0 }

// DefaultSettings are written into the engine configuration on every ensure: no automatic quarantine or cleaning
// (destructive actions only on user request from the panel), signature updates on, no engine self-upgrade
// (engine versions ship with signed agent releases), and OwnerSettings.
var DefaultSettings = []string{
	"quarantine_hits=0",
	"quarantine_clean=0",
	"autoupdate_signatures=1",
	"autoupdate_version=0",
	OwnerSettings[0],
}

// OwnerSettings make scans cover files of root, too: what an administrator copied into a site can be infected like
// everything else there. The files of the server next to the sites are left out by their place, see
// scanner.Engine.SkipServerFiles, which comes first.
var OwnerSettings = []string{"scan_ignore_root=0"}

// ScanDays is the setting for how many days the engine's daily scan looks back.
const ScanDays = "scan_days"

// RealtimeScanDays is its value with real-time protection.
const RealtimeScanDays = 2

// RealtimeSettings are written once when real-time protection is switched on: the daily scan covers two days, and hits of
// silent checks raise no daily mail of their own (they are scanned again on record and reported like every scan).
var RealtimeSettings = []string{
	"scan_days=2",
	"cron_digest_hook=0",
}

// ErrNoBundle means the binary was built without the engine tag and no bundle file was given.
var ErrNoBundle = errors.New("this build does not include the scanner engine bundle; use --bundle FILE or a release build")

// ErrUpgradeRequired means the installed engine is older than the bundled minimum and upgrades were disabled.
var ErrUpgradeRequired = errors.New("installed scanner engine is older than the supported minimum")

// Options control a single ensure/remove run.
type Options struct {
	Bundle         []byte        // bundle contents; the embedded bundle if nil
	ExpectedSHA256 string        // hex hash the bundle must match; Pinned().SHA256 if empty
	WorkDir        string        // the bundle is extracted into a private temporary directory under it; os.TempDir() if empty
	Stderr         io.Writer     // setup progress output; discarded if nil
	Timeout        time.Duration // upper bound for setup (signature download included); 20 minutes if zero
	// Prefix installs the engine into this directory without root (agent user mode); empty for a system install.
	Prefix string
	// Refresh limits Ensure to an engine that is there: the action is ActionAbsent without one, and ActionBusy if its
	// files would have to be replaced while it is in use.
	Refresh bool
}

// Actions of a run with Options.Refresh that did nothing.
const (
	ActionAbsent = "absent"
	ActionBusy   = "busy"
)

// Values of EnsureResult.ScanFix: whether the engine has the bundle's correction for scans that miss infected files.
const (
	ScanFixApplied = "applied" // it was added to the engine that was there
	ScanFixUnknown = "unknown" // missing or cannot be told; the engine's files were changed or locked on this server
)

// SettingChange is one configuration value that ensure changed.
type SettingChange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// EnsureResult is the JSON line printed by `setup ensure`.
type EnsureResult struct {
	Action            string                   `json:"action"` // installed | upgraded | unchanged
	Version           string                   `json:"version"`
	PreviousVersion   *string                  `json:"previous_version"`
	InstalledByBundle bool                     `json:"installed_by_bundle"`
	EngineDir         string                   `json:"engine_dir"`
	EngineBin         string                   `json:"engine_bin"`
	MonitorService    string                   `json:"monitor_service"` // disabled | kept_enabled | unchanged
	ScanFix           string                   `json:"scan_fix"`        // present, or one of the ScanFix values
	SettingsChanged   map[string]SettingChange `json:"settings_changed"`
	Error             string                   `json:"error,omitempty"`
}

// RemoveResult is the JSON line printed by `setup remove`.
type RemoveResult struct {
	Action           string  `json:"action"` // removed | absent
	QuarantineBackup *string `json:"quarantine_backup"`
	Error            string  `json:"error,omitempty"`
}

// Ensure installs the engine if missing, upgrades it if older than the bundled version (unless noUpgrade) and writes
// the given settings into its configuration.
func Ensure(ctx context.Context, o Options, noUpgrade bool, settings []string) (*EnsureResult, error) {
	args := []string{"ensure"}
	if o.Prefix != "" {
		args = append(args, "--prefix", o.Prefix)
	}
	if noUpgrade {
		args = append(args, "--no-upgrade")
	}
	if o.Refresh {
		args = append(args, "--refresh")
	}
	for _, s := range settings {
		args = append(args, "--set", s)
	}
	var res EnsureResult
	code, err := runSetup(ctx, o, args, &res)
	if code == 3 {
		return &res, fmt.Errorf("%w: %s", ErrUpgradeRequired, res.Error)
	}
	if err != nil {
		return nil, err
	}
	switch {
	case o.Refresh && (res.Action == ActionAbsent || res.Action == ActionBusy):
		return &res, nil
	case res.Action != "installed" && res.Action != "upgraded" && res.Action != "unchanged":
		return nil, fmt.Errorf("scanner engine setup: unexpected action %q", res.Action)
	case !filepath.IsAbs(res.EngineDir) || !filepath.IsAbs(res.EngineBin) || res.Version == "":
		return nil, errors.New("scanner engine setup: incomplete result")
	}
	return &res, nil
}

// ignoreList is the file name of the engine's list of paths that no scan covers.
const ignoreList = "ignore_paths"

// ShippedIgnores returns the absolute paths in the ignore list the bundle comes with (bundle: the embedded one if nil).
// They are the engine's own places in a system install.
func ShippedIgnores(bundle []byte) ([]string, error) {
	if bundle == nil {
		bundle = embedded
	}
	if len(bundle) == 0 {
		return nil, ErrNoBundle
	}
	gz, err := gzip.NewReader(bytes.NewReader(bundle))
	if err != nil {
		return nil, fmt.Errorf("scanner engine bundle: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("scanner engine bundle: no %s in it", ignoreList)
		}
		if err != nil {
			return nil, fmt.Errorf("scanner engine bundle: %w", err)
		}
		if h.Typeflag != tar.TypeReg || path.Base(h.Name) != ignoreList {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 64<<10))
		if err != nil {
			return nil, fmt.Errorf("scanner engine bundle: %w", err)
		}
		var paths []string
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); path.IsAbs(line) {
				paths = append(paths, path.Clean(line))
			}
		}
		return paths, nil
	}
}

// Marks of a user install in the engine directory: setupMark is written by every install, foundMark if there already
// was an engine that the setup had not installed.
const (
	setupMark = ".towerhound-setup"
	foundMark = ".towerhound-found"
)

// InstalledByBundle reports whether the engine of a user install in dir comes from the bundle. It also holds for an
// install that failed halfway, which Ensure returned an error for: the engine is there, or its parts are in a directory
// next to dir (<dir>.new.<pid>, <dir>.old.<pid>).
func InstalledByBundle(dir string) bool {
	exists := func(elem ...string) bool {
		_, err := os.Lstat(filepath.Join(elem...))
		return err == nil
	}
	parts, _ := filepath.Glob(dir + ".*.*")
	parts = slices.DeleteFunc(parts, func(p string) bool { return !partSuffix.MatchString(strings.TrimPrefix(p, dir)) })
	if exists(dir, foundMark) || slices.ContainsFunc(parts, func(p string) bool { return exists(p, foundMark) }) {
		return false
	}
	if exists(dir) {
		return exists(dir, setupMark)
	}
	return len(parts) > 0
}

var partSuffix = regexp.MustCompile(`^\.(old|new)\.[0-9]{1,7}(\.[0-9]+)?$`)

// Remove uninstalls the engine; a non-empty quarantine is moved or copied to quarantineBackup first.
func Remove(ctx context.Context, o Options, quarantineBackup string) (*RemoveResult, error) {
	var res RemoveResult
	args := []string{"remove", "--quarantine-backup", quarantineBackup}
	if o.Prefix != "" {
		args = append(args, "--prefix", o.Prefix)
	}
	if _, err := runSetup(ctx, o, args, &res); err != nil {
		return nil, err
	}
	if res.Action != "removed" && res.Action != "absent" {
		return nil, fmt.Errorf("scanner engine setup: unexpected action %q", res.Action)
	}
	return &res, nil
}

// runSetup verifies and extracts the bundle, runs setup and decodes its last stdout line into out.
// It returns setup's exit code (-1 if it did not run).
func runSetup(ctx context.Context, o Options, args []string, out any) (int, error) {
	bundle := o.Bundle
	if bundle == nil {
		bundle = embedded
	}
	if len(bundle) == 0 {
		return -1, ErrNoBundle
	}
	want := o.ExpectedSHA256
	if want == "" {
		want = Pinned().SHA256
	}
	sum := sha256.Sum256(bundle)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, want) {
		return -1, fmt.Errorf("scanner engine bundle hash mismatch: got %s, want %s", got, want)
	}
	if o.WorkDir != "" {
		if err := os.MkdirAll(o.WorkDir, 0o700); err != nil {
			return -1, err
		}
	}
	dir, err := os.MkdirTemp(o.WorkDir, "engine-")
	if err != nil {
		return -1, err
	}
	defer os.RemoveAll(dir)
	if err := extract(bundle, dir); err != nil {
		return -1, fmt.Errorf("scanner engine bundle: %w", err)
	}

	timeout := o.Timeout
	if timeout == 0 {
		timeout = 20 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "setup"), args...)
	cmd.Dir = dir
	home := "/root"
	if o.Prefix != "" {
		// A user install writes the user's crontab; crontab(1) and the engine expect the user's own HOME.
		if home = os.Getenv("HOME"); home == "" {
			home = "/"
		}
	}
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=" + home}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = o.Stderr
	runErr := cmd.Run()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}

	line := lastLine(stdout.Bytes())
	decodeErr := json.Unmarshal(line, out)
	if runErr != nil {
		msg := runErr.Error()
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(line, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		return code, fmt.Errorf("scanner engine setup %s failed: %s", args[0], msg)
	}
	if decodeErr != nil {
		return code, fmt.Errorf("scanner engine setup %s: unreadable result %q", args[0], line)
	}
	return code, nil
}

func lastLine(b []byte) []byte {
	var last []byte
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if l := bytes.TrimSpace(sc.Bytes()); len(l) > 0 {
			last = append(last[:0], l...)
		}
	}
	return last
}

// extract unpacks a gzip tar archive into dir. Only directories, regular files and relative symlinks that stay inside
// dir are accepted; permissions are limited to 0755.
func extract(bundle []byte, dir string) error {
	gz, err := gzip.NewReader(bytes.NewReader(bundle))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	inside := func(p string) bool {
		rel, err := filepath.Rel(dir, p)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, "../") && !filepath.IsAbs(rel)
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if filepath.IsAbs(h.Name) {
			return fmt.Errorf("absolute path in archive: %s", h.Name)
		}
		target := filepath.Join(dir, h.Name)
		if !inside(target) {
			return fmt.Errorf("path escapes the archive: %s", h.Name)
		}
		mode := os.FileMode(h.Mode) & 0o755
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, io.LimitReader(tr, h.Size))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(h.Linkname) || !inside(filepath.Join(filepath.Dir(target), h.Linkname)) {
				return fmt.Errorf("symlink escapes the archive: %s -> %s", h.Name, h.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(h.Linkname, target); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported entry type %q: %s", h.Typeflag, h.Name)
		}
	}
}
