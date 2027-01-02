package packages

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/firewall"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

const (
	// PlanLife is how long a plan may be used.
	PlanLife = time.Hour
	// Directories of earlier previews hold Composer's output, for the administrator of the server.
	keepPlans = 7 * 24 * time.Hour
	maxPlans  = 50
	// maxStored is what all of them may take on the disk; a single one is about 18 MB at most.
	maxStored = 256 << 20
	// maxChanges is the most changes the result lists; the body of a result is limited to 256 KiB.
	maxChanges = 1000
)

// Planner is the root side.
type Planner struct {
	Dir      string // plans and the output of Composer; 0700
	Composer *Composer
	Scanner  func(context.Context) apps.Scanner // scan roots and excluded paths of the inventory
	Sites    func(context.Context) []apps.Site  // sites of the web server
	// SoleRoot is the document root if the web server has one site only, "" if it has more or not all of them are known.
	SoleRoot func(context.Context) string
	OwnAddrs func() []netip.Addr
	Log      *slog.Logger
	// Root is a fake root directory in tests; empty in production.
	Root string

	// Ask returns the status of a page of a site, 0 = no complete answer; apps.PageStatus.
	Ask func(ctx context.Context, s apps.Site, uri string) int

	sandbox sandbox
	mu      sync.Mutex    // one preview or change at a time
	wait    time.Duration // between two requests to a site; 0 = askEvery
	free    func(dir string) int64
}

// NewPlanner returns the planner of production. exe is the installed agent binary.
func NewPlanner(dir, exe string, c *Composer, log *slog.Logger) *Planner {
	var nft nftLoader
	if bin := firewall.FindNft(); bin != "" {
		nft = firewall.Exec{Bin: bin}
	}
	return &Planner{Dir: dir, Composer: c, Log: log, sandbox: newSystemd(exe, filepath.Join(dir, "units"), nft)}
}

// Support returns "" or the reason this server cannot be managed.
func (p *Planner) Support() string { return p.sandbox.support() }

// ComposerInfo returns the Composer version on this server and the number of the record of blocked versions.
func (p *Planner) ComposerInfo(now time.Time) (version string, block int64) {
	return p.Composer.Info(now)
}

// PHPVersions lists the PHP versions a person can choose from.
func (p *Planner) PHPVersions() []string {
	out := []string{}
	for _, v := range InstalledPHP(p.Root) {
		out = append(out, v.Version)
	}
	return out
}

// Clean ends a worker an earlier process of the agent left behind and takes the slice and the firewall table away.
func (p *Planner) Clean(ctx context.Context) {
	if p.sandbox.support() == "" {
		p.sandbox.clean(ctx)
	}
}

// Result is the result object of packages_plan (agent protocol §24.3).
type Result struct {
	PlanID           string   `json:"plan_id"`
	Digest           string   `json:"digest"`
	ExpiresAt        int64    `json:"expires_at"`
	Deployment       string   `json:"deployment"` // how the project gets onto the server; "" = unknown
	PHP              string   `json:"php"`
	Composer         string   `json:"composer"`
	Changes          []Change `json:"changes"`
	ChangesTruncated bool     `json:"changes_truncated"`
	// Unresolved are packages of a fix for which there is no version composer.json allows.
	Unresolved []string `json:"unresolved"`
	// AllDependencies: direct dependencies that were not named have to move as well.
	AllDependencies bool `json:"all_dependencies"`
	// Dev: the packages for development are installed.
	Dev bool `json:"dev"`
}

// plan is plan.json. Its digest covers the two files as well, by their digests: what a person approves is exactly this.
type plan struct {
	V         int      `json:"v"`
	ID        string   `json:"id"`
	CreatedAt int64    `json:"created_at"`
	ExpiresAt int64    `json:"expires_at"`
	Path      string   `json:"path"`
	Dev       uint64   `json:"dev"`
	Ino       uint64   `json:"ino"`
	UID       uint32   `json:"uid"`
	GID       uint32   `json:"gid"`
	Operation string   `json:"operation"`
	Packages  []string `json:"packages"`
	PHP       string   `json:"php"`
	Composer  string   `json:"composer"`
	Manifest  string   `json:"composer_json_sha256"`
	OldLock   string   `json:"composer_lock_sha256"`
	NewLock   string   `json:"new_lock_sha256"`
	WithDev   bool     `json:"with_dev"`
}

var (
	idPattern  = regexp.MustCompile(`^[0-9A-Z]{26}$`)
	badPath    = regexp.MustCompile(`["'\\\x00-\x1f\x7f]`)
	exactCI4   = regexp.MustCompile(`^v?([0-9]+\.[0-9]+\.[0-9]+)$`)
	ci4Package = "codeigniter4/framework"
)

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Plan works out what the operation would change. id is the id of the command. allow are the addresses of policy.toml.
func (p *Planner) Plan(ctx context.Context, id string, a Args, allow []netip.Prefix) (*Result, *Error) {
	if !p.mu.TryLock() {
		return nil, fail(CodeBusy, "another package update is running on this server")
	}
	defer p.mu.Unlock()
	now := time.Now()
	if perr := p.ready(id); perr != nil {
		return nil, perr
	}
	pr, perr := p.inspect(ctx, a)
	if perr != nil {
		return nil, perr
	}
	defer pr.Close()
	composer, version, perr := p.Composer.Ready(ctx, now)
	if perr != nil {
		return nil, perr
	}

	dir := filepath.Join(p.Dir, id)
	p.prune(now)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fail(CodeFailed, "cannot create %s", dir)
	}
	ans, perr := p.ask(ctx, id, dir, pr, composer, allow)
	if perr != nil {
		return nil, perr
	}
	res, perr := pr.result(ctx, ans)
	if perr != nil {
		return nil, perr
	}
	if perr := pr.unchanged(); perr != nil {
		return nil, perr
	}
	rec := plan{V: 1, ID: id, CreatedAt: now.Unix(), ExpiresAt: now.Add(PlanLife).Unix(), Path: pr.Path, Dev: pr.dev, Ino: pr.ino, UID: pr.owner.UID, GID: pr.owner.GID,
		Operation: a.Operation, Packages: a.Packages, PHP: pr.php.Version, Composer: version, Manifest: digest(pr.manifest), OldLock: digest(pr.lock),
		NewLock: digest(ans.Lock), WithDev: pr.installed == nil || pr.installed.Dev}
	body, err := json.Marshal(rec)
	if err == nil {
		err = errors.Join(fsutil.WriteFileAtomic(filepath.Join(dir, "composer.json"), pr.manifest, 0o600),
			fsutil.WriteFileAtomic(filepath.Join(dir, "composer.lock"), ans.Lock, 0o600), fsutil.WriteFileAtomic(filepath.Join(dir, "plan.json"), body, 0o600))
	}
	if err != nil {
		return nil, fail(CodeFailed, "the plan could not be stored on the server")
	}
	res.PlanID, res.Digest, res.ExpiresAt = id, digest(body), rec.ExpiresAt
	res.PHP, res.Composer, res.Deployment, res.Dev = pr.php.Version, version, pr.Deployment(), rec.WithDev
	return res, nil
}

// ready reports whether the worker can run at all.
func (p *Planner) ready(id string) *Error {
	if !idPattern.MatchString(id) {
		return fail(CodeFailed, "invalid id")
	}
	if why := p.sandbox.support(); why != "" {
		return fail(CodeSandbox, "%s", map[string]string{
			ReasonNoSystemd: "this server does not run systemd", ReasonOldSystemd: "systemd is too old to restrict the process; 239 is the oldest that can",
			ReasonCgroupV1: "this server uses cgroup v1, where the network of a process cannot be restricted",
		}[why])
	}
	return nil
}

// project is what root found out about the project.
type project struct {
	*apps.Project
	args           Args
	sites          []apps.Site
	dev, ino       uint64
	owner          *Owner
	php            PHP
	manifest, lock []byte
	locked         *Lock
	installed      *Lock  // vendor/composer/installed.json; nil without a vendor directory
	copy           []byte // composer.json as Composer gets it
}

// inspect reads the project. It starts nothing.
func (p *Planner) inspect(ctx context.Context, a Args) (*project, *Error) {
	sc := p.Scanner(ctx)
	opened, err := sc.OpenProject(a.Path)
	if err != nil {
		if errors.Is(err, apps.ErrExcluded) {
			return nil, fail(CodeNotProject, "policy.toml excludes this project")
		}
		return nil, fail(CodeNotProject, "this is not a project directory below the scan roots")
	}
	pr := &project{Project: opened, args: a}
	if perr := p.fill(ctx, pr); perr != nil {
		opened.Close()
		return nil, perr
	}
	return pr, nil
}

func (p *Planner) fill(ctx context.Context, pr *project) *Error {
	if badPath.MatchString(pr.Path) {
		return fail(CodeUnsupported, "the path has quotes, backslashes or control characters")
	}
	st, err := pr.Stat(".")
	if err != nil {
		return fail(CodeNotProject, "the project directory cannot be read")
	}
	pr.dev, pr.ino = uint64(st.Dev), st.Ino
	pr.sites = p.Sites(ctx)
	var perr *Error
	if pr.owner, perr = findOwner(p.Root, pr.Stat, func() bool { return onlySite(pr.Path, p.SoleRoot(ctx)) }); perr != nil {
		return perr
	}
	for _, f := range []struct {
		name  string
		into  *[]byte
		limit int64
	}{{"composer.json", &pr.manifest, maxManifest}, {"composer.lock", &pr.lock, maxFile}} {
		if *f.into, err = pr.ReadFile(f.name, f.limit); apps.IsTooLarge(err) {
			return fail(CodeTooLarge, "%s is larger than %d MB", f.name, f.limit>>20)
		} else if err != nil {
			return fail(CodeUnsupported, "%s cannot be read", f.name)
		}
	}
	if pr.args.Operation == opRollback {
		return nil // Composer does not run; what the files say does not matter
	}
	// What a customer wrote must not keep root busy.
	ctx, cancel := context.WithTimeout(ctx, readTime)
	defer cancel()
	if pr.locked, err = ParseLock(ctx, pr.lock); ctx.Err() != nil {
		return errSlow()
	} else if err != nil {
		return fail(CodeUnsupported, "composer.lock cannot be read")
	}
	if b, err := pr.ReadFile("vendor/composer/installed.json", maxFile); err == nil {
		if pr.installed, err = ParseLock(ctx, b); ctx.Err() != nil {
			return errSlow()
		} else if err != nil {
			return fail(CodeUnsupported, "vendor/composer/installed.json cannot be read")
		}
	}
	for _, name := range pr.args.Packages {
		if _, ok := pr.locked.Packages[name]; !ok {
			return &Error{Code: CodeUnresolvable, Message: "a named package is not in composer.lock", Packages: []string{name}}
		}
	}
	if pr.copy, perr = prepareManifest(ctx, pr.manifest, pr.locked); perr != nil {
		return perr
	}
	pr.php, perr = choosePHP(p.Root, pr.args.PHP, pr.Path, pr.owner, pr.sites)
	return perr
}

func errSlow() *Error {
	return fail(CodeTimeout, "reading the Composer files of the project took too long")
}

// onlySite reports whether the document root of the only site belongs to this project.
func onlySite(project, root string) bool {
	if root == "" {
		return false
	}
	_, inside := under(root, project)
	_, above := under(project, root)
	return inside || above
}

// limits are version limits for this run. CodeIgniter 4 needs changes in app/ by hand for a later minor version, so it
// stays on its own unless a person chose otherwise.
func (pr *project) limits() []string {
	if p, ok := pr.locked.Packages[ci4Package]; ok && !pr.args.Minor {
		if m := exactCI4.FindStringSubmatch(p.Version); m != nil {
			return []string{ci4Package + ":~" + m[1]}
		}
	}
	return nil
}

// ask has the worker work the preview out.
func (p *Planner) ask(ctx context.Context, id, dir string, pr *project, composer string, allow []netip.Prefix) (*answer, *Error) {
	log, err := os.OpenFile(filepath.Join(dir, "output.log"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fail(CodeFailed, "the output of Composer could not be stored")
	}
	defer log.Close()
	j := pr.composerJob(composer, pr.args.Operation, pr.lock)
	j.Operation, j.Packages, j.With = pr.args.Operation, pr.args.Packages, pr.limits()
	ans, perr := p.work(ctx, work{unit: id, pr: pr, job: j, allow: allow, log: &limited{w: log, left: maxLog}})
	if perr != nil {
		perr.Packages = pr.known(perr.Packages)
		p.Log.Warn("package preview failed", "id", id, "code", perr.Code, "output", log.Name())
	}
	return ans, perr
}

// composerJob is a job in which Composer runs.
func (pr *project) composerJob(composer, operation string, lock []byte) job {
	return job{PHP: pr.php.Bin, Composer: composer, Home: pr.owner.Home, Manifest: pr.copy, Lock: lock, Config: composerConfig(operation, pr.locked)}
}

// work is one run of the worker.
type work struct {
	unit string // part of the name of the service
	pr   *project
	job  job
	// write is the directory the worker may write to, nil = none.
	write *directory
	// offline: without any network. allow opens more than the internet.
	offline bool
	allow   []netip.Prefix
	in      io.Reader // follows the job; nil = nothing
	out     io.Writer // gets what follows the answer; nil = nobody
	log     io.Writer
}

// publicAddr stands for the internet: a worker that is offline must not reach it.
var publicAddr = netip.AddrFrom4([4]byte{1, 1, 1, 1})

// work runs the worker and checks the form of its answer. When it returns, nothing of the worker runs any more.
func (p *Planner) work(ctx context.Context, w work) (*answer, *Error) {
	n := newNetwork(readResolvConf(), p.OwnAddrs(), w.allow)
	if w.offline {
		n.resolvers = nil
	}
	pr := w.pr
	w.job.Expect = expectation{UID: pr.owner.UID, GID: pr.owner.GID, Groups: pr.owner.Groups, ReadOnly: []string{"/", "/etc", "/var/lib"},
		Project: pr.Path, Dev: pr.dev, Ino: pr.ino, Closed: n.probes(), Resolvers: n.resolvers, Write: w.write}
	if w.offline {
		w.job.Expect.Closed = append(w.job.Expect.Closed, publicAddr)
	}
	u := unit{id: w.unit, owner: pr.owner, net: n, offline: w.offline, large: w.in != nil || w.out != nil}
	if w.write != nil {
		u.write = w.write.Path
	}
	if _, ok := under(pr.Path, u.write); u.write == "" || !ok {
		w.job.Expect.ReadOnly = append(w.job.Expect.ReadOnly, pr.Path)
	}
	body, err := json.Marshal(w.job)
	if err != nil {
		return nil, fail(CodeFailed, "the job could not be encoded")
	}
	in := io.Reader(bytes.NewReader(append(body, '\n')))
	if w.in != nil {
		in = io.MultiReader(in, w.in)
	}
	defer p.sandbox.clean(context.WithoutCancel(ctx))
	if err := p.sandbox.prepare(ctx, n); err != nil {
		p.Log.Warn("the restricted process for package updates cannot be set up", "err", err)
		return nil, fail(CodeSandbox, "the network of the restricted process could not be closed on this server")
	}
	out := &split{body: w.out}
	runErr := p.sandbox.run(ctx, u, in, out, w.log)
	if ctx.Err() != nil {
		return nil, fail(CodeTimeout, "the agent was stopped or it took too long")
	}
	ans, perr := readAnswer(out.head.Bytes())
	if perr == nil && w.out != nil && runErr != nil {
		// Only the exit code tells whether what followed the answer is complete.
		perr = fail(CodeFailed, "the restricted process stopped before it was done")
	}
	if perr != nil {
		p.Log.Warn("restricted process failed", "unit", w.unit, "step", w.job.Step, "code", perr.Code, "err", runErr)
	}
	return ans, perr
}

// split keeps the two lines of the answer and passes on what follows.
type split struct {
	head  bytes.Buffer
	lines int
	body  io.Writer
}

func (s *split) Write(b []byte) (int, error) {
	n := len(b)
	for s.lines < 2 && len(b) > 0 {
		i := bytes.IndexByte(b, '\n') + 1
		if i == 0 {
			i = len(b)
		} else {
			s.lines++
		}
		if s.head.Len()+i > maxAnswer {
			return 0, errTooLarge
		}
		s.head.Write(b[:i])
		b = b[i:]
	}
	if len(b) > 0 && s.body != nil {
		if _, err := s.body.Write(b); err != nil {
			return 0, err
		}
	}
	return n, nil
}

var messages = map[string]string{
	CodePHPTooOld:    "the PHP version of the site is too old, Composer needs 7.2.5 or later",
	CodeUnresolvable: "Composer found no versions that fit composer.json, close the vulnerabilities and can be installed",
	CodeNetwork:      "Composer could not reach packagist.org or another repository of the project",
	CodeTimeout:      "Composer did not finish in time",
	CodeFailed:       "Composer stopped with an error; its output is on the server",

	CodeStale:         "the project changed since the preview",
	CodeDiskFull:      "there is not enough space on the disk, or the quota of the account is used up",
	CodeTooLarge:      "vendor is larger than 1 GB, or the new packages are larger than 2 GB",
	CodeOwnerMismatch: "vendor has files of another user, or a group the new packages could not be given",
	CodeVendorOwn:     "vendor has files Composer did not install; move them elsewhere first, they would be lost",
	CodeUnsupported:   "the file system cannot swap two directories in one step",
}

// readAnswer reads the lines of the worker. Nothing of its text goes any further: a code has its message here, and a name
// must be one of composer.lock (see result).
func readAnswer(out []byte) (*answer, *Error) {
	rd := bufio.NewReader(bytes.NewReader(out))
	next := func() (*answer, bool) {
		line, err := rd.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) || len(line) == 0 {
			return nil, false
		}
		var a answer
		return &a, json.Unmarshal(line, &a) == nil
	}
	a, ok := next()
	if !ok {
		return nil, fail(CodeSandbox, "the restricted process could not be started")
	}
	if !a.Checked {
		text, ok := checkTexts[a.Check]
		if !ok {
			text = "the restricted process did not pass its checks"
		}
		return nil, fail(CodeSandbox, "%s", text)
	}
	if a, ok = next(); !ok {
		return nil, fail(CodeFailed, "the restricted process was stopped, probably because it needed too much memory or time")
	}
	if a.Code == "" {
		return a, nil
	}
	text, ok := messages[a.Code]
	if !ok {
		a.Code, text = CodeFailed, messages[CodeFailed]
	}
	return a, &Error{Code: a.Code, Message: text, Packages: a.Names}
}

// result compares the lock files. Composer's answer is checked like a file of the customer.
func (pr *project) result(ctx context.Context, a *answer) (*Result, *Error) {
	if len(a.Lock) > maxFile {
		return nil, fail(CodeTooLarge, "the new composer.lock is larger than 16 MB")
	}
	ctx, cancel := context.WithTimeout(ctx, readTime)
	defer cancel()
	next, err := ParseLock(ctx, a.Lock)
	if ctx.Err() != nil {
		return nil, errSlow()
	}
	if err != nil {
		return nil, fail(CodeFailed, "the new composer.lock cannot be read")
	}
	a.Lock = keepHash(a.Lock, pr.locked.Hash, next.Hash)
	res := &Result{Unresolved: pr.known(a.Unresolved), AllDependencies: a.AllDependencies}
	if pr.args.Operation == OpInstall {
		now := pr.installed
		if now == nil {
			now = &Lock{Packages: map[string]Locked{}, Dev: true}
		}
		res.Changes = diff(now, pr.locked, now.Dev)
	} else {
		res.Changes = diff(pr.locked, next, true)
	}
	if len(res.Changes) > maxChanges {
		res.Changes, res.ChangesTruncated = res.Changes[:maxChanges], true
	}
	return res, nil
}

// known keeps the names composer.lock has.
func (pr *project) known(names []string) []string {
	out := []string{}
	for _, n := range names {
		if _, ok := pr.locked.Packages[n]; ok && !slices.Contains(out, n) && len(out) < MaxPackages {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// unchanged reports whether the project still is what the plan was made for.
func (pr *project) unchanged() *Error {
	for name, was := range map[string][]byte{"composer.json": pr.manifest, "composer.lock": pr.lock} {
		if b, err := pr.ReadFile(name, maxFile); err != nil || !bytes.Equal(b, was) {
			return fail(CodeChanged, "%s changed while the preview was prepared", name)
		}
	}
	return nil
}

// prune removes the directories of old previews. They belong to the agent; no file of a project is in there.
func (p *Planner) prune(now time.Time) {
	entries, err := os.ReadDir(p.Dir)
	if err != nil {
		return
	}
	type old struct {
		name string
		at   time.Time
	}
	var list []old
	for _, e := range entries {
		if info, err := e.Info(); err == nil && e.IsDir() && idPattern.MatchString(e.Name()) {
			list = append(list, old{e.Name(), info.ModTime()})
		}
	}
	slices.SortFunc(list, func(a, b old) int { return b.at.Compare(a.at) })
	stored := int64(0)
	for i, e := range list {
		dir := filepath.Join(p.Dir, e.name)
		files, _ := os.ReadDir(dir)
		for _, f := range files {
			if info, err := f.Info(); err == nil {
				stored += info.Size()
			}
		}
		if i >= maxPlans-1 || now.Sub(e.at) > keepPlans || stored > maxStored {
			_ = os.RemoveAll(dir)
		}
	}
}

// ParseAllowHosts reads policy.toml [packages] allow_hosts: addresses and networks, no names, which would depend on a DNS
// answer. Loopback stays closed.
func ParseAllowHosts(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil || a.Zone() != "" {
				return nil, errors.New(`"` + s + `": not an address or network`)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		if p = p.Masked(); p.Bits() == 0 || p.Addr().IsLoopback() || p.Overlaps(netip.MustParsePrefix("127.0.0.0/8")) || p.Contains(metadata) {
			return nil, errors.New(`"` + s + `": loopback, 169.254.169.254 and the whole internet cannot be opened`)
		}
		out = append(out, p)
	}
	return out, nil
}
