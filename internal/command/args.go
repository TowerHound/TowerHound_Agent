package command

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/iplist"
	"github.com/TowerHound/TowerHound_Agent/internal/ips"
	"github.com/TowerHound/TowerHound_Agent/internal/packages"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/siteblock"
	"github.com/TowerHound/TowerHound_Agent/internal/ulid"
)

// Validated is a command that passed the allow list and is ready to run.
type Validated struct {
	Action string
	// Argv is the argv defined by the protocol; the first element is "scanner" (the executor substitutes the real binary path).
	Argv []string
	// Path is the resolved path passed to the scanner engine for scan actions (trailing /).
	Path string
	// ScanID is the scan to stop (kill), or the one whose report has the file (quarantine, clean).
	ScanID string
	// File is the one file the action applies to (quarantine, clean), or the original location of the file being restored
	// (restore).
	File string
	// Gone means that the file to restore is not in the quarantine any more.
	Gone bool
	// Firewall is the rule set of firewall_apply; Revision the target of firewall_confirm / firewall_rollback.
	Firewall *firewall.Spec
	Revision int64
	// IPS is the policy of ips_policy; Args its JSON as signed.
	IPS  *ips.Policy
	Args json.RawMessage
	// IPList is the setting of ip_list; Args holds its JSON as well.
	IPList *iplist.Policy
	// SiteBlocks is the setting of site_blocks; Args holds its JSON as well.
	SiteBlocks *siteblock.Policy
	// Packages are the args of packages_plan, Apply those of packages_apply and Rollback those of packages_rollback.
	Packages *packages.Args
	Apply    *packages.ApplyArgs
	Rollback *packages.RollbackArgs
}

// Checker implements protocol §6.2 steps 7-9: allow list, local restriction (policy.toml), argument and path checks.
type Checker struct {
	Policy     policy.Policy
	ScannerDir string // scanner engine directory; scanner.DefaultDir if empty
	// Home is set in user mode: the user's home directory replaces the built-in scan roots (home, vhost, all sites).
	Home string
	// Root is a fake root directory in tests; empty in production.
	Root string
}

var (
	userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	// The protocol pattern without lookahead; the length (4-253) is checked separately.
	domainPattern = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)
	homePattern   = regexp.MustCompile(`^/home[0-9]*/([^/]+)/`)
	vhostPattern  = regexp.MustCompile(`^/var/www/vhosts/([^/]+)/`)
	// The directories that hold every site or home on the server: all sites in one scan.
	sitesPattern = regexp.MustCompile(`^/(?:var/www|home[0-9]*)/`)
)

// ValidDomain reports whether a Plesk vhost directory name matches the protocol pattern.
func ValidDomain(d string) bool { return len(d) >= 4 && len(d) <= 253 && domainPattern.MatchString(d) }

// ValidUser reports whether a home directory user name matches the pattern.
func ValidUser(u string) bool { return userPattern.MatchString(u) }

// Check validates the action and builds the argv.
func (c Checker) Check(p *Payload) (*Validated, *Rejection) {
	// 7. allow list.
	if !slices.Contains(policy.Commands, p.Action) {
		return nil, reject(CodeUnknownAction, "action %q is not in the allow list", p.Action)
	}
	// 8. local restriction (policy.toml).
	if !c.Policy.Permits(p.Action) {
		return nil, reject(CodePolicyDenied, "policy.toml mode=%s: %s is not permitted", c.Policy.Mode, p.Action)
	}
	// 9. arguments.
	switch p.Action {
	case policy.ScanAll, policy.ScanRecent:
		var a struct {
			Path *string `json:"path"`
			Days *int    `json:"days"`
		}
		if err := strictDecode(p.Args, &a); err != nil || a.Path == nil {
			return nil, reject(CodeInvalidArgs, "expected args {path%s}", map[bool]string{true: ", days"}[p.Action == policy.ScanRecent])
		}
		if (p.Action == policy.ScanAll) != (a.Days == nil) {
			return nil, reject(CodeInvalidArgs, "days is only allowed, and required, for scan_recent")
		}
		if a.Days != nil && (*a.Days < 1 || *a.Days > 365) {
			return nil, reject(CodeInvalidArgs, "days must be between 1 and 365")
		}
		real, rj := c.ScanPath(*a.Path)
		if rj != nil {
			return nil, rj
		}
		if p.Action == policy.ScanAll {
			return &Validated{Action: p.Action, Path: real, Argv: []string{"scanner", "-b", "-a", real}}, nil
		}
		return &Validated{Action: p.Action, Path: real, Argv: []string{"scanner", "-b", "-r", real, strconv.Itoa(*a.Days)}}, nil

	case policy.Kill:
		var a struct {
			ScanID *string `json:"scan_id"`
		}
		if err := strictDecode(p.Args, &a); err != nil || a.ScanID == nil || !scanner.ValidScanID(*a.ScanID) {
			return nil, reject(CodeInvalidArgs, "expected args {scan_id: SCANID}")
		}
		return &Validated{Action: p.Action, Argv: []string{"scanner", "--kill", *a.ScanID}, ScanID: *a.ScanID}, nil

	case policy.Quarantine, policy.Clean:
		// Always one file. There is no form for all files of a scan: each of them needs a decision of its own.
		var a struct {
			FindingID *string `json:"finding_id"`
			ScanID    *string `json:"scan_id"`
			File      *string `json:"file"`
		}
		if err := strictDecode(p.Args, &a); err != nil || a.FindingID == nil || a.ScanID == nil || a.File == nil ||
			!ulid.Valid(*a.FindingID) || !scanner.ValidScanID(*a.ScanID) {
			return nil, reject(CodeInvalidArgs, "expected args {finding_id, scan_id, file}")
		}
		if !strings.HasPrefix(*a.File, "/") || len(*a.File) > maxShownPath || hasControl(*a.File) {
			return nil, reject(CodeInvalidArgs, "file must be an absolute path without control characters")
		}
		return &Validated{Action: p.Action, Argv: fileArgv(p.Action, listName(p.ID)), ScanID: *a.ScanID, File: *a.File}, nil

	case policy.Restore:
		var a struct {
			FindingID      *string `json:"finding_id"`
			File           *string `json:"file"`
			QuarantinePath *string `json:"quarantine_path"`
		}
		if err := strictDecode(p.Args, &a); err != nil || a.FindingID == nil || a.File == nil || a.QuarantinePath == nil || !ulid.Valid(*a.FindingID) {
			return nil, reject(CodeInvalidArgs, "expected args {finding_id, file, quarantine_path}")
		}
		if c.goneFromQuarantine(*a.File, *a.QuarantinePath) {
			return &Validated{Action: p.Action, Argv: []string{"scanner", "-s", *a.QuarantinePath}, File: *a.File, Gone: true}, nil
		}
		qp, rj := c.RestoreTarget(*a.File, *a.QuarantinePath)
		if rj != nil {
			return nil, rj
		}
		orig, err := readInfoPath(c.Root + qp + ".info") // as it is on the disk
		if err != nil {
			return nil, reject(CodeInvalidArgs, "could not read %s.info", filepath.Base(qp))
		}
		return &Validated{Action: p.Action, Argv: []string{"scanner", "-s", qp}, File: orig}, nil

	case policy.FirewallApply:
		spec, err := firewall.ParseSpec(p.Args)
		if err != nil {
			return nil, reject(CodeInvalidArgs, "%v", err)
		}
		return &Validated{Action: p.Action, Argv: []string{"nft", "-f", "-"}, Firewall: spec, Revision: spec.Revision}, nil

	case policy.FirewallConfirm, policy.FirewallRollback:
		var a struct {
			Revision *int64 `json:"revision"`
		}
		if err := strictDecode(p.Args, &a); err != nil || a.Revision == nil || *a.Revision < 1 {
			return nil, reject(CodeInvalidArgs, "expected args {revision}")
		}
		return &Validated{Action: p.Action, Argv: []string{"nft", "-f", "-"}, Revision: *a.Revision}, nil

	case policy.IPSPolicy:
		pol, err := ips.ParsePolicy(p.Args)
		if err != nil {
			return nil, reject(CodeInvalidArgs, "%v", err)
		}
		// Switching off is always accepted; everything else is not while policy.toml keeps the scoring off.
		if pol.Mode != ips.ModeOff && !c.Policy.IPSEnabled {
			return nil, reject(CodePolicyDenied, "policy.toml [ips] enabled = false")
		}
		// Blocking changes the firewall: it needs the same local permission as the port access rules.
		if pol.Mode == ips.ModeBlock && !c.Policy.Permits(policy.FirewallApply) {
			return nil, reject(CodePolicyDenied, "policy.toml does not permit firewall_apply, which blocking addresses needs")
		}
		return &Validated{Action: p.Action, Argv: []string{"ips", pol.Mode}, IPS: pol, Args: p.Args}, nil

	case policy.IPList:
		pol, err := iplist.ParsePolicy(p.Args)
		if err != nil {
			return nil, reject(CodeInvalidArgs, "%v", err)
		}
		if pol.Enabled && !c.Policy.Permits(policy.FirewallApply) {
			return nil, reject(CodePolicyDenied, "policy.toml does not permit firewall_apply, which blocking addresses needs")
		}
		return &Validated{Action: p.Action, Argv: []string{"ip_list", map[bool]string{true: "on", false: "off"}[pol.Enabled]}, IPList: pol, Args: p.Args}, nil

	case policy.SiteBlocks:
		pol, err := siteblock.ParsePolicy(p.Args)
		if err != nil {
			return nil, reject(CodeInvalidArgs, "%v", err)
		}
		if pol.Enabled && !c.Policy.Permits(policy.FirewallApply) {
			return nil, reject(CodePolicyDenied, "policy.toml does not permit firewall_apply, which blocking addresses needs")
		}
		return &Validated{Action: p.Action, Argv: []string{"site_blocks", map[bool]string{true: "on", false: "off"}[pol.Enabled]}, SiteBlocks: pol, Args: p.Args}, nil

	case policy.PackagesPlan:
		a, rj := packagesArgs(p.Args)
		if rj != nil {
			return nil, rj
		}
		return &Validated{Action: p.Action, Argv: []string{"packages", a.Operation}, Packages: a}, nil
	case policy.PackagesApply:
		var a struct {
			PlanID *string `json:"plan_id"`
			Digest *string `json:"digest"`
			Check  *string `json:"check"`
		}
		if err := strictDecode(p.Args, &a); err != nil || a.PlanID == nil || a.Digest == nil {
			return nil, reject(CodeInvalidArgs, "expected args {plan_id, digest, check?}")
		}
		if !packages.ValidID(*a.PlanID) || !packages.ValidDigest(*a.Digest) {
			return nil, reject(CodeInvalidArgs, "plan_id must be a ULID and digest a SHA-256 in hex")
		}
		check, rj := checkArg(a.Check)
		if rj != nil {
			return nil, rj
		}
		return &Validated{Action: p.Action, Argv: []string{"packages", "apply"}, Apply: &packages.ApplyArgs{PlanID: *a.PlanID, Digest: *a.Digest, Check: check}}, nil
	case policy.PackagesRollback:
		var a struct {
			ChangeID *string `json:"change_id"`
			Check    *string `json:"check"`
		}
		if err := strictDecode(p.Args, &a); err != nil || a.ChangeID == nil {
			return nil, reject(CodeInvalidArgs, "expected args {change_id, check?}")
		}
		if !packages.ValidID(*a.ChangeID) {
			return nil, reject(CodeInvalidArgs, "change_id must be a ULID")
		}
		check, rj := checkArg(a.Check)
		if rj != nil {
			return nil, rj
		}
		return &Validated{Action: p.Action, Argv: []string{"packages", "rollback"}, Rollback: &packages.RollbackArgs{ChangeID: *a.ChangeID, Check: check}}, nil
	}
	return nil, reject(CodeUnknownAction, "action %q", p.Action)
}

// packagesArgs reads the args of packages_plan. What the project has is checked later; here it is made sure that no name
// can be taken for an option or a version.
func packagesArgs(raw json.RawMessage) (*packages.Args, *Rejection) {
	var a struct {
		Path      *string  `json:"path"`
		Operation *string  `json:"operation"`
		Packages  []string `json:"packages"`
		PHP       *string  `json:"php"`
		Minor     bool     `json:"minor"`
	}
	if err := strictDecode(raw, &a); err != nil || a.Path == nil || a.Operation == nil || a.Packages == nil {
		return nil, reject(CodeInvalidArgs, "expected args {path, operation, packages, php?, minor?}")
	}
	if p := *a.Path; !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || len(p) > 4096 || !utf8.ValidString(p) || hasControl(p) {
		return nil, reject(CodeInvalidArgs, "path must be absolute and clean")
	}
	out := &packages.Args{Path: *a.Path, Operation: *a.Operation, Packages: a.Packages, Minor: a.Minor}
	switch out.Operation {
	case packages.OpFix, packages.OpUpdate:
		if len(a.Packages) < 1 || len(a.Packages) > packages.MaxPackages {
			return nil, reject(CodeInvalidArgs, "%s needs 1 to %d packages", out.Operation, packages.MaxPackages)
		}
	case packages.OpAll, packages.OpInstall:
		if len(a.Packages) > 0 {
			return nil, reject(CodeInvalidArgs, "%s takes no packages", out.Operation)
		}
	default:
		return nil, reject(CodeInvalidArgs, "operation must be fix, update, all or install")
	}
	for i, name := range a.Packages {
		if !packages.ValidName(name) || slices.Contains(a.Packages[:i], name) {
			return nil, reject(CodeInvalidArgs, "packages[%d] is not a package name or is there twice", i)
		}
	}
	if a.PHP != nil {
		if !packages.ValidPHP(*a.PHP) {
			return nil, reject(CodeInvalidArgs, "php must be a version like 8.3")
		}
		out.PHP = *a.PHP
	}
	return out, nil
}

// checkArg reads the address that is asked for before and after a change. It has no host: the request stays on this server.
func checkArg(s *string) (string, *Rejection) {
	if s == nil {
		return "", nil
	}
	if !packages.ValidCheck(*s) {
		return "", reject(CodeInvalidArgs, "check must be a path of the site that starts with one /")
	}
	return *s, nil
}

// maxShownPath is the longest path as scanner.Printable writes it: four characters for a byte.
const maxShownPath = 4 * 4096

// strictDecode rejects unknown fields (protocol §6.4: here an unknown field is a security boundary).
func strictDecode(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("extra data after args")
	}
	return nil
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// realpath runs EvalSymlinks under the root prefix; it fails if the result escapes the root.
func (c Checker) realpath(p string) (string, error) {
	r, err := filepath.EvalSymlinks(c.Root + p)
	if err != nil {
		return "", err
	}
	if c.Root != "" {
		root, err := filepath.EvalSymlinks(c.Root)
		if err != nil {
			return "", err
		}
		if r != root && !strings.HasPrefix(r, root+"/") {
			return "", fmt.Errorf("%s is outside the test root", r)
		}
		r = strings.TrimPrefix(r, root)
		if r == "" {
			r = "/"
		}
	}
	return r, nil
}

// ScanPath implements the protocol §6.4 scan path check; it returns the resolved path (trailing /) to pass to the scanner engine.
func (c Checker) ScanPath(p string) (string, *Rejection) {
	// 1. format.
	if !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") || len(p) > 4096 || !utf8.ValidString(p) || hasControl(p) ||
		strings.Contains(p, "//") || strings.Contains(p, "/./") || strings.Contains(p, "/../") {
		return "", reject(CodeInvalidArgs, "path must be absolute, clean and end with /")
	}
	// 2. realpath is a directory.
	real, err := c.realpath(p)
	if err != nil {
		return "", reject(CodePathNotAllowed, "could not resolve path")
	}
	if st, err := os.Stat(c.Root + real); err != nil || !st.IsDir() {
		return "", reject(CodePathNotAllowed, "path is not a directory")
	}
	// 3. inside, or equal to, one of the allowed scan roots (roots are resolved with realpath too).
	roots := slices.Clone(c.Policy.ExtraScanRoots)
	if c.Home != "" {
		roots = append(roots, strings.TrimSuffix(c.Home, "/")+"/")
	} else {
		if m := homePattern.FindStringSubmatch(p); m != nil && ValidUser(m[1]) {
			roots = append(roots, m[0])
		}
		if m := vhostPattern.FindStringSubmatch(p); m != nil && ValidDomain(m[1]) {
			roots = append(roots, m[0])
		}
		if m := sitesPattern.FindString(p); m != "" {
			roots = append(roots, m)
		}
	}
	for _, root := range roots {
		rr, err := c.realpath(root)
		if err != nil || rr == "/" {
			continue
		}
		if real == rr || strings.HasPrefix(real, rr+"/") {
			// 4. pass the resolved path to the scanner engine.
			return real + "/", nil
		}
	}
	return "", reject(CodePathNotAllowed, "path is outside the allowed scan roots")
}

// RestoreTarget implements the protocol §6.4 restore check; it returns the resolved path of the quarantine file.
// .info format (scanner engine quarantine metadata): a header line starting with "#" plus a single
// data line owner:group:mode:size:hash:atime:mtime:ctime:path; the path is the last field and may contain ":".
func (c Checker) RestoreTarget(file, quarantinePath string) (string, *Rejection) {
	if !strings.HasPrefix(file, "/") || strings.ContainsRune(file, 0) || !strings.HasPrefix(quarantinePath, "/") || strings.ContainsRune(quarantinePath, 0) {
		return "", reject(CodeInvalidArgs, "file and quarantine_path must be absolute and contain no NUL")
	}
	qdir, err := c.realpath(filepath.Join(c.scannerDir(), "quarantine"))
	if err != nil {
		return "", reject(CodeInvalidArgs, "quarantine directory does not exist")
	}
	if filepath.Dir(quarantinePath) == filepath.Clean(filepath.Join(c.scannerDir(), "quarantine")) {
		name, ok := c.quarantineName(qdir, filepath.Base(quarantinePath))
		if !ok {
			return "", reject(CodeInvalidArgs, "several files in the quarantine have this name; restore the file on the server")
		}
		quarantinePath = filepath.Join(qdir, name)
	}
	real, err := c.realpath(quarantinePath)
	if err != nil || filepath.Dir(real) != qdir {
		return "", reject(CodeInvalidArgs, "quarantine_path is not in the quarantine directory")
	}
	if st, err := os.Lstat(c.Root + real); err != nil || !st.Mode().IsRegular() {
		return "", reject(CodeInvalidArgs, "quarantine_path is not a regular file")
	}
	orig, err := readInfoPath(c.Root + real + ".info")
	if err != nil {
		return "", reject(CodeInvalidArgs, "could not read %s.info", filepath.Base(real))
	}
	if !scanner.KnownAs(orig, file) {
		return "", reject(CodeInvalidArgs, "original path in .info does not match args.file")
	}
	return real, nil
}

// goneFromQuarantine reports whether quarantinePath names a file directly in the quarantine directory that is not there.
// It is false if that cannot be told, for example because the directory itself is missing.
func (c Checker) goneFromQuarantine(file, quarantinePath string) bool {
	if !filepath.IsAbs(file) || !filepath.IsAbs(quarantinePath) || filepath.Clean(quarantinePath) != quarantinePath {
		return false
	}
	qdir, err := c.realpath(filepath.Join(c.scannerDir(), "quarantine"))
	if err != nil {
		return false
	}
	if dir, err := c.realpath(filepath.Dir(quarantinePath)); err != nil || dir != qdir {
		return false
	}
	entries, err := os.ReadDir(c.Root + qdir)
	name := filepath.Base(quarantinePath)
	return err == nil && !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return scanner.KnownAs(e.Name(), name) })
}

// quarantineName returns the name on the disk of the quarantine file that the API knows by this name. It is false if
// that can be more than one, which only happens with names from agents that did not tell them apart (scanner.KnownAs).
func (c Checker) quarantineName(qdir, name string) (string, bool) {
	entries, _ := os.ReadDir(c.Root + qdir)
	found := ""
	for _, e := range entries {
		if scanner.Printable(e.Name()) == name {
			return e.Name(), true
		}
		if scanner.KnownAs(e.Name(), name) {
			if found != "" {
				return "", false
			}
			found = e.Name()
		}
	}
	if found == "" {
		return name, true
	}
	return found, true
}

func (c Checker) scannerDir() string {
	if c.ScannerDir == "" {
		return scanner.DefaultDir
	}
	return c.ScannerDir
}

// readInfoPath reads the original path from a quarantine .info file.
func readInfoPath(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	sc.Buffer(make([]byte, 0, 8192), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ":", 9)
		if len(fields) != 9 || !strings.HasPrefix(fields[8], "/") {
			return "", errors.New("unexpected .info format")
		}
		return fields[8], nil
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", errors.New("no data line in .info")
}
