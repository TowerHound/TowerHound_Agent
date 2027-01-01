package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// DefaultDir is where the agent expects the scanner engine (agent.toml scanner_dir).
const DefaultDir = "/usr/local/towerhound/scanner"

// DefaultBinName is the engine entry point inside the engine directory (agent.toml scanner_bin overrides it).
const DefaultBinName = "scanner"

// Runner runs the scanner engine; tests use a fake implementation.
type Runner interface {
	// Run executes the engine with the given arguments without a shell and returns stdout.
	Run(ctx context.Context, args ...string) ([]byte, error)
}

// Engine invokes the engine binary by absolute path, not via PATH (protocol §6.4).
type Engine struct {
	Dir     string        // engine directory; DefaultDir if empty
	BinPath string        // absolute path of the entry point; <Dir>/scanner if empty
	Timeout time.Duration // upper bound for a single read call
}

// Bin returns the absolute path of the engine binary.
func (m Engine) Bin() string {
	if m.BinPath != "" {
		return m.BinPath
	}
	return filepath.Join(m.dir(), DefaultBinName)
}

func (m Engine) dir() string {
	if m.Dir == "" {
		return DefaultDir
	}
	return m.Dir
}

// QuarantineDir is the engine's quarantine directory.
func (m Engine) QuarantineDir() string { return filepath.Join(m.dir(), "quarantine") }

// SessionDir is where the engine keeps its scan reports. Without root that is in the engine's directory for the user;
// should there be several, after the user was renamed, it is the one in use.
func (m Engine) SessionDir() (string, error) {
	if os.Geteuid() == 0 {
		return filepath.Join(m.dir(), "sess"), nil
	}
	found, err := filepath.Glob(filepath.Join(m.dir(), "pub", "*", "sess"))
	if err != nil {
		return "", err
	}
	var dir string
	var used time.Time
	for _, d := range found {
		if st, err := os.Stat(d); err == nil && st.IsDir() && (dir == "" || st.ModTime().After(used)) {
			dir, used = d, st.ModTime()
		}
	}
	if dir == "" {
		return "", fs.ErrNotExist
	}
	return dir, nil
}

var (
	signatureType   = regexp.MustCompile(`\{(HEX|MD5|SHA256|CAV|YARA|CSIG)\}`)
	signatureNumber = regexp.MustCompile(`\.[0-9]+$`)
)

// HasCleaner reports whether the engine has a rule that removes what the signature stands for. It has one for a few
// signatures only.
func (m Engine) HasCleaner(signature string) bool {
	name := signatureType.ReplaceAllLiteralString(signature, "")
	name = signatureNumber.ReplaceAllLiteralString(name, "")
	if name == "" || strings.Contains(name, "/") {
		return false
	}
	for _, rule := range []string{name, "custom." + name} {
		if st, err := os.Stat(filepath.Join(m.dir(), "clean", rule)); err == nil && st.Mode().IsRegular() {
			return true
		}
	}
	return false
}

// IgnoreListFile is the engine's list of paths left out of every scan, one per line.
func (m Engine) IgnoreListFile() string { return filepath.Join(m.dir(), "ignore_paths") }

// IgnoreOwnDir adds the engine directory to the engine's ignore list unless it is already there. The engine ships
// cleanup rules and signature data that contain the patterns it looks for; a scan that covers the engine directory
// (user mode installs it under the scanned home directory) would report those files as malware. The lines of the list
// are patterns that match anywhere in a path, so entries for the engine's own files are tied to the start of the path:
// they must not cover a directory of a site that looks like them. shipped are the lines the engine comes with; they name
// the places of a system install and are tied to the start of the path even if nothing is there, as in user mode. Other
// entries stay as they are. Nothing is done while the engine is not installed. Reports whether the list was changed.
func (m Engine) IgnoreOwnDir(shipped []string) (bool, error) {
	if !m.Available() {
		return false, nil
	}
	dir := filepath.Clean(m.dir())
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false, err
	}
	own := func(p string) bool {
		if p == dir || slices.Contains(shipped, p) {
			return true
		}
		p, err := filepath.EvalSymlinks(p) // also the link to its entry point
		return err == nil && (p == real || strings.HasPrefix(p, real+"/"))
	}
	pattern := func(p string) string { return "^" + regexp.QuoteMeta(p) + "(/|$)" }

	list := m.IgnoreListFile()
	b, err := os.ReadFile(list)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	mode := os.FileMode(0o640)
	if st, err := os.Stat(list); err == nil {
		mode = st.Mode().Perm()
	}
	var lines []string
	if text := strings.TrimSuffix(string(b), "\n"); text != "" {
		lines = strings.Split(text, "\n")
	}
	changed := false
	for i, line := range lines {
		if p := strings.TrimSpace(line); filepath.IsAbs(p) && own(filepath.Clean(p)) {
			lines[i], changed = pattern(filepath.Clean(p)), true
		}
	}
	if !slices.Contains(lines, pattern(dir)) {
		lines, changed = append(lines, pattern(dir)), true
	}
	if !changed {
		return false, nil
	}
	return true, fsutil.WriteFileAtomic(list, []byte(strings.Join(lines, "\n")+"\n"), mode)
}

// Available reports whether the binary exists and is executable.
func (m Engine) Available() bool {
	st, err := os.Stat(m.Bin())
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

// SigUpdatedAt returns the newest mtime among the files in the signature directory
// (heartbeat scanner.sig_updated_at).
func (m Engine) SigUpdatedAt() (int64, bool) {
	entries, err := os.ReadDir(filepath.Join(m.dir(), "sigs"))
	if err != nil {
		return 0, false
	}
	var newest int64
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if t := info.ModTime().Unix(); t > newest {
			newest = t
		}
	}
	return newest, newest > 0
}

// Run executes with a fixed environment (PATH, LANG=C); stderr is only included in the error message.
func (m Engine) Run(ctx context.Context, args ...string) ([]byte, error) {
	timeout := m.Timeout
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.Bin(), args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 512 {
			msg = msg[len(msg)-512:]
		}
		return stdout.Bytes(), fmt.Errorf("scanner: %s: %w: %s", strings.Join(args, " "), err, msg)
	}
	return stdout.Bytes(), nil
}

// ReadList runs and parses `scanner --json-report list`.
func ReadList(ctx context.Context, r Runner) (*List, error) {
	out, err := r.Run(ctx, "--json-report", "list")
	if err != nil {
		return nil, err
	}
	return ParseList(out)
}

// ReadReport runs and parses `scanner --json-report <SCANID>`.
func ReadReport(ctx context.Context, r Runner, scanID string) (*Report, error) {
	if !ValidScanID(scanID) {
		return nil, errors.New("scanner: invalid SCANID")
	}
	out, err := r.Run(ctx, "--json-report", scanID)
	if err != nil {
		return nil, err
	}
	return ParseReport(out, scanID)
}
