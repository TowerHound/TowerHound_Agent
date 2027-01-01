package packages

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// WorkerCommand is the command of towerhound-agent that runs inside the sandbox.
const WorkerCommand = "packages-worker"

// job is what root hands the worker on stdin. It holds everything: the worker reads nothing else of the project but
// auth.json, which root never reads.
type job struct {
	Expect    expectation
	PHP       string
	Composer  string
	Home      string
	Operation string
	Packages  []string
	// With are version limits for this run only ("codeigniter4/framework:~4.5.2").
	With     []string
	Manifest []byte
	Lock     []byte
	Config   []byte // config.json of Composer's own directory
}

// answer is what the worker says, one JSON object per line: first that its checks are done, then the result. Root treats
// it like a file of the customer.
type answer struct {
	Checked    bool     `json:"checked,omitempty"`
	Check      string   `json:"check,omitempty"` // the limit that does not hold
	Code       string   `json:"code,omitempty"`
	PHP        string   `json:"php,omitempty"`
	Lock       []byte   `json:"lock,omitempty"`
	Unresolved nameList `json:"unresolved,omitempty"`
	// Names are the packages of the project that Composer names in its explanation.
	Names nameList `json:"names,omitempty"`
	// AllDependencies: also direct dependencies of the project that the packages need had to move.
	AllDependencies bool `json:"all_dependencies,omitempty"`
}

// RunWorker is the command inside the sandbox. It refuses to run as root.
func RunWorker(stdin io.Reader, stdout, stderr io.Writer) int {
	if os.Geteuid() == 0 || os.Getuid() == 0 {
		fmt.Fprintln(stderr, "this command is started by the agent and never runs as root")
		return 2
	}
	var j job
	if err := json.NewDecoder(io.LimitReader(stdin, 3*maxAnswer)).Decode(&j); err != nil {
		fmt.Fprintln(stderr, "cannot read the job:", err)
		return 2
	}
	w := worker{job: j, sys: realSystem(), tmp: os.TempDir(), log: stderr}
	ctx, cancel := context.WithTimeout(context.Background(), workerTime)
	defer cancel()
	enc := json.NewEncoder(stdout)
	if name, err := w.sys.selfCheck(j.Expect); err != nil {
		fmt.Fprintf(stderr, "check %s: %v\n", name, err)
		_ = enc.Encode(answer{Check: name})
		return 1
	}
	_ = enc.Encode(answer{Checked: true})
	_ = enc.Encode(w.plan(ctx))
	return 0
}

type worker struct {
	job job
	sys system
	tmp string
	log io.Writer

	dir string // directory with the copy of composer.json and composer.lock
	env []string
}

// plan runs Composer on a copy of the two files and returns the new lock file.
func (w *worker) plan(ctx context.Context) answer {
	php, code := w.phpVersion(ctx)
	if code != "" {
		return answer{Code: code, PHP: php}
	}
	a := w.compose(ctx)
	a.PHP = php
	if a.Code != "" && ctx.Err() != nil {
		a.Code = CodeTimeout
	}
	return a
}

func (w *worker) compose(ctx context.Context) answer {
	if err := w.setUp(); err != nil {
		fmt.Fprintln(w.log, err)
		return answer{Code: CodeFailed}
	}
	j := w.job
	switch j.Operation {
	case OpInstall:
		code, names := w.composer(ctx, "install", "--dry-run", "--no-autoloader")
		return answer{Code: code, Names: names, Lock: j.Lock}
	case OpAll:
		code, names := w.composer(ctx, w.update(nil)...)
		return w.result(answer{Code: code, Names: names})
	}
	code, names, all := w.updatePackages(ctx, j.Packages)
	if code != CodeUnresolvable || j.Operation != OpFix || len(j.Packages) < 2 {
		return w.result(answer{Code: code, Names: names, AllDependencies: all})
	}
	// One package without a fix must not keep the others from theirs.
	a := answer{}
	for _, p := range j.Packages {
		code, _, all := w.updatePackages(ctx, []string{p})
		switch code {
		case "":
			a.AllDependencies = a.AllDependencies || all
		case CodeUnresolvable:
			a.Unresolved = append(a.Unresolved, p)
		default:
			return answer{Code: code}
		}
	}
	if len(a.Unresolved) == len(j.Packages) {
		return answer{Code: CodeUnresolvable, Names: names, Unresolved: a.Unresolved}
	}
	return w.result(a)
}

func (w *worker) result(a answer) answer {
	if a.Code != "" {
		return a
	}
	b, err := readLimited(filepath.Join(w.dir, "composer.lock"), maxFile)
	if err != nil {
		fmt.Fprintln(w.log, err)
		return answer{Code: CodeFailed}
	}
	a.Lock = b
	return a
}

// updatePackages updates the packages and what they need. Only if that is not possible, direct dependencies of the project
// may move as well. A failed run leaves composer.lock as it was.
func (w *worker) updatePackages(ctx context.Context, packages []string) (code string, names []string, all bool) {
	code, names = w.composer(ctx, w.update(packages, "--with-dependencies", "--minimal-changes")...)
	if code != CodeUnresolvable {
		return code, names, false
	}
	code, names = w.composer(ctx, w.update(packages, "--with-all-dependencies", "--minimal-changes")...)
	return code, names, true
}

func (w *worker) update(packages []string, options ...string) []string {
	args := append([]string{"update", "--no-install"}, options...)
	for _, limit := range w.job.With {
		name, _, _ := strings.Cut(limit, ":")
		// Composer refuses a limit for a package the run does not touch.
		if len(packages) == 0 || slices.Contains(packages, name) {
			args = append(args, "--with", limit)
		}
	}
	return append(append(args, "--"), packages...)
}

// setUp makes the copy Composer works on. HOME is empty: a configuration of the user there is not used, only the passwords
// of private repositories are.
func (w *worker) setUp() error {
	w.dir = filepath.Join(w.tmp, "project")
	home := filepath.Join(w.tmp, "home")
	for _, d := range []string{w.dir, home, filepath.Join(w.tmp, "cache")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	files := map[string][]byte{filepath.Join(w.dir, "composer.json"): w.job.Manifest, filepath.Join(w.dir, "composer.lock"): w.job.Lock,
		filepath.Join(home, "config.json"): w.job.Config}
	const maxAuth = 1 << 20
	if b, err := readLimited(filepath.Join(w.job.Expect.Project, "auth.json"), maxAuth); err == nil {
		files[filepath.Join(w.dir, "auth.json")] = b
	}
	for _, p := range []string{".config/composer/auth.json", ".composer/auth.json"} {
		if b, err := readLimited(filepath.Join(w.job.Home, p), maxAuth); err == nil && w.job.Home != "" {
			files[filepath.Join(home, "auth.json")] = b
			break
		}
	}
	for name, b := range files {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			return err
		}
	}
	w.env = []string{
		"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "TERM=dumb",
		"HOME=" + home, "TMPDIR=" + w.tmp, "COMPOSER_HOME=" + home, "COMPOSER_CACHE_DIR=" + filepath.Join(w.tmp, "cache"),
		"COMPOSER_NO_INTERACTION=1", "COMPOSER_NO_AUDIT=1", "COMPOSER_DISABLE_XDEBUG_WARN=1", "COMPOSER_DISABLE_NETWORK=0",
		// Below MemoryMax, so that PHP says what is wrong instead of being killed.
		"COMPOSER_MEMORY_LIMIT=1200M",
		"COMPOSER_POLICY=1", "COMPOSER_POLICY_ADVISORIES_BLOCK=1", "COMPOSER_POLICY_MALWARE_BLOCK=1",
	}
	return nil
}

func readLimited(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("file is too large")
	}
	return b, err
}

// php returns the command. A file the configuration runs before every script belongs to the site.
func (w *worker) php(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, w.job.PHP, append([]string{"-d", "auto_prepend_file=", "-d", "auto_append_file="}, args...)...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir, cmd.Env = w.tmp, w.env
	if cmd.Env == nil {
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	}
	return cmd
}

// oldestPHP is the oldest version Composer supports.
const oldestPHP = 70205

func (w *worker) phpVersion(ctx context.Context) (version, code string) {
	var out bytes.Buffer
	cmd := w.php(ctx, "-r", "echo PHP_VERSION_ID;")
	cmd.Stdout, cmd.Stderr = &limited{w: &out, left: 1024}, w.log
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(w.log, "php:", err)
		return "", CodeFailed
	}
	n, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil {
		return "", CodeFailed
	}
	version = fmt.Sprintf("%d.%d.%d", n/10000, n/100%100, n%100)
	if n < oldestPHP {
		return version, CodePHPTooOld
	}
	return version, ""
}

// Exit codes of Composer.
const (
	exitUnresolvable = 2
	exitNetwork      = 100
)

// nameInOutput finds package names in what Composer prints.
var nameInOutput = regexp.MustCompile(`[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*`)

// composer runs one Composer command. It returns "" when it worked, or an error code and the packages Composer names.
func (w *worker) composer(ctx context.Context, args ...string) (code string, names []string) {
	always := []string{"--no-plugins", "--no-scripts", "--no-interaction", "--no-ansi", "--no-progress", "--working-dir=" + w.dir}
	cmd := w.php(ctx, slices.Concat([]string{w.job.Composer, args[0]}, always, args[1:])...)
	var out bytes.Buffer
	both := io.MultiWriter(w.log, &limited{w: &out, left: 1 << 20})
	cmd.Stdout, cmd.Stderr = both, both
	fmt.Fprintf(w.log, "$ composer %s\n", strings.Join(args, " "))
	err := cmd.Run()
	if err == nil {
		return "", nil
	}
	fmt.Fprintln(w.log, "composer:", err)
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return CodeFailed, nil
	}
	switch exit.ExitCode() {
	case exitUnresolvable:
		locked, err := ParseLock(ctx, w.job.Lock)
		if err != nil {
			return CodeUnresolvable, nil
		}
		for _, n := range nameInOutput.FindAllString(out.String(), -1) {
			n = strings.TrimRight(n, ".")
			if _, ok := locked.Packages[n]; ok && !slices.Contains(names, n) && len(names) < 50 {
				names = append(names, n)
			}
		}
		return CodeUnresolvable, names
	case exitNetwork:
		return CodeNetwork, nil
	}
	return CodeFailed, nil
}
