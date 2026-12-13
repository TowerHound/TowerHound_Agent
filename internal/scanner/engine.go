package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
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
