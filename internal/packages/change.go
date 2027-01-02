package packages

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// A change prepares the new vendor directory completely, swaps it with the one of the site in one step and asks the site for
// a page before and after. Until the swap the project is as it was; after it, everything that goes wrong puts the earlier
// packages back. Each step is written down before it starts (record), so that an agent that was stopped in the middle knows
// what to do when it starts again (Recover).

const (
	// BackupLife is how long the earlier packages can be put back, and keepBackups how many of a project.
	BackupLife  = 14 * 24 * time.Hour
	keepBackups = 3
	// maxBackup is the most one backup may take on the disk, maxBackups all of them together. freeState stays free where
	// they are, freeProject where the site is.
	maxBackup  = 1 << 30
	maxBackups = 10 << 30
	freeState  = 5 << 30
	// freeRollback has to be left of that disk while a rollback reads its backup; to put something right, less has to do.
	freeRollback = 256 << 20
	freeProject  = 1 << 30
	// undoTime is how long the agent goes on trying to put the earlier packages back after that failed.
	undoTime = 24 * time.Hour
	// keepRecords is how many records without a backup stay, for the administrator of the server.
	keepRecords = 30

	// ApplyTime and RollbackTime are the time for everything up to the swap.
	ApplyTime    = 24 * time.Minute
	RollbackTime = 10 * time.Minute
)

// opRollback is the operation of a project that is opened for its backup only.
const opRollback = "rollback"

// States of a record.
const (
	statePreparing = "preparing" // the project is as it was
	statePlacing   = "placing"   // the swap may have taken place
	stateFinishing = "finishing" // the change stays; only the earlier vendor directory is left to delete
	stateUndoing   = "undoing"   // the earlier packages are to be put back
	stateDone      = "done"
	stateUndone    = "undone"   // the earlier packages are back by themselves
	stateFailed    = "failed"   // nothing was changed, or Code says what could not be put back
	stateReverted  = "reverted" // done, and put back by a later command
)

// record is change.json.
type record struct {
	V      int    `json:"v"`
	ID     string `json:"id"`
	State  string `json:"state"`
	At     int64  `json:"at"`
	Path   string `json:"path"`
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	PHP    string `json:"php"`
	Plan   string `json:"plan,omitempty"`
	Undoes string `json:"undoes,omitempty"` // the change a rollback puts back
	// Check is the address that is asked for besides the home page, also when a later process has to decide whether the site works.
	Check string `json:"check,omitempty"`
	// Outside is where the new packages are prepared when the web server serves the project itself; "" = in the project.
	Outside *directory `json:"outside,omitempty"`
	Stage   string     `json:"stage"`
	// StageIno is the number of the new vendor directory: whether vendor has it tells whether the swap took place.
	StageIno uint64 `json:"stage_ino"`
	Absent   bool   `json:"absent"` // there was no vendor directory before
	Laravel  bool   `json:"laravel"`
	Manifest string `json:"composer_json_sha256"`
	OldLock  string `json:"old_lock_sha256"`
	NewLock  string `json:"new_lock_sha256"`
	Backup   string `json:"backup_sha256,omitempty"`
	// Until is when the backup is deleted, 0 = there is none.
	Until int64  `json:"backup_until,omitempty"`
	Code  string `json:"code,omitempty"`
	// UndoFailed: the earlier packages could not be put back, and the panel knows. Since then a person may have repaired the site.
	UndoFailed bool `json:"undo_failed,omitempty"`
	Steps      int  `json:"steps"`

	dir string
}

// ApplyArgs are the arguments of packages_apply.
type ApplyArgs struct {
	PlanID string
	Digest string
	// Check is an address of the site that is asked for besides the home page; empty = none.
	Check string
}

// RollbackArgs are the arguments of packages_rollback.
type RollbackArgs struct {
	ChangeID string
	Check    string
}

// Outcome is the result object of packages_apply and packages_rollback (agent protocol §24.8).
type Outcome struct {
	ChangeID string `json:"change_id"`
	Pages    []Page `json:"pages"`
	// Unchecked is why Pages does not tell whether the site works; "" when it does.
	Unchecked string `json:"unchecked"`
	// BackupUntil is when the earlier packages are deleted, 0 when they cannot be put back.
	BackupUntil int64 `json:"backup_until"`
	// Migrations: a package has a database migration it did not have before.
	Migrations bool `json:"migrations"`
}

func (p *Planner) changes() string { return filepath.Join(p.Dir, "changes") }

func (p *Planner) limitsFile() string { return filepath.Join(p.Dir, "limits.json") }

func (r *record) file(name string) string { return filepath.Join(r.dir, name) }

// save writes the record down. Nothing may happen that is not in there.
func (r *record) save(state string) *Error {
	r.State = state
	b, err := json.Marshal(r)
	if err == nil {
		err = fsutil.WriteFileAtomic(r.file("change.json"), b, 0o600)
	}
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return fail(CodeDiskFull, "the disk of the agent's state directory is full")
	}
	if err != nil {
		return fail(CodeFailed, "the state of the update could not be stored on the server")
	}
	return nil
}

func readRecord(dir string) (*record, error) {
	b, err := readLimited(filepath.Join(dir, "change.json"), 1<<20)
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.dir = dir; r.ID != filepath.Base(dir) || !stagePattern.MatchString(r.Stage) {
		return nil, errors.New("not a record")
	}
	return &r, nil
}

func (r *record) finished() bool {
	return slices.Contains([]string{stateDone, stateUndone, stateFailed, stateReverted}, r.State)
}

// run is a change while it is made.
type run struct {
	*record
	p        *Planner
	pr       *project
	log      io.Writer
	composer string
	allow    []netip.Prefix
	before   []byte // composer.lock as it was and as it will be
	after    []byte
}

// Apply makes the change of a plan. The result is set as well when the site stopped working and the earlier packages are back.
func (p *Planner) Apply(ctx context.Context, id string, a ApplyArgs, allow []netip.Prefix) (*Outcome, *Error) {
	if !p.mu.TryLock() {
		return nil, fail(CodeBusy, "another package update is running on this server")
	}
	defer p.mu.Unlock()
	now := time.Now()
	if perr := p.ready(id); perr != nil {
		return nil, perr
	}
	rec, lock, perr := p.readPlan(a, now)
	if perr != nil {
		return nil, perr
	}
	early, cancel := context.WithTimeout(ctx, ApplyTime)
	defer cancel()
	pr, perr := p.inspect(early, Args{Path: rec.Path, Operation: rec.Operation, Packages: rec.Packages, PHP: rec.PHP})
	if perr != nil {
		return nil, perr
	}
	defer pr.Close()
	if pr.dev != rec.Dev || pr.ino != rec.Ino || pr.owner.UID != rec.UID || pr.owner.GID != rec.GID || digest(pr.manifest) != rec.Manifest || digest(pr.lock) != rec.OldLock {
		return nil, fail(CodeStale, "the project changed since the preview")
	}
	next, err := ParseLock(early, lock)
	if err != nil {
		return nil, fail(CodeStale, "the stored plan cannot be read")
	}
	composer, _, perr := p.Composer.Ready(early, now)
	if perr != nil {
		return nil, perr
	}
	r := &run{p: p, pr: pr, composer: composer, allow: allow, before: pr.lock, after: lock,
		record: &record{ID: id, Plan: rec.ID, PHP: rec.PHP, Manifest: rec.Manifest, OldLock: rec.OldLock, NewLock: rec.NewLock}}
	_, old := pr.locked.Packages[laravel]
	_, soon := next.Packages[laravel]
	r.Laravel = old || soon
	done, perr := r.begin(now)
	if perr != nil {
		return nil, perr
	}
	defer done()
	return r.make(ctx, early, a.Check, func() *Error { return r.prepare(early, next, rec.WithDev) })
}

const laravel = "laravel/framework"

// readPlan reads what a preview stored. The digest is the one a person saw in the panel and covers both files.
func (p *Planner) readPlan(a ApplyArgs, now time.Time) (*plan, []byte, *Error) {
	stale := fail(CodeStale, "there is no such preview on this server any more; make a new one")
	if !idPattern.MatchString(a.PlanID) {
		return nil, nil, stale
	}
	dir := filepath.Join(p.Dir, a.PlanID)
	body, err := readLimited(filepath.Join(dir, "plan.json"), 1<<20)
	if err != nil || digest(body) != a.Digest {
		return nil, nil, stale
	}
	var rec plan
	if err := json.Unmarshal(body, &rec); err != nil || rec.V != 1 || rec.ID != a.PlanID {
		return nil, nil, stale
	}
	if now.Unix() >= rec.ExpiresAt || now.Unix() < rec.CreatedAt-60 {
		return nil, nil, fail(CodeStale, "the preview is older than an hour; make a new one")
	}
	lock, err := readLimited(filepath.Join(dir, "composer.lock"), maxFile)
	if err != nil || digest(lock) != rec.NewLock {
		return nil, nil, stale
	}
	return &rec, lock, nil
}

// Rollback puts the packages back that an earlier change replaced.
func (p *Planner) Rollback(ctx context.Context, id string, a RollbackArgs) (*Outcome, *Error) {
	if !p.mu.TryLock() {
		return nil, fail(CodeBusy, "another package update is running on this server")
	}
	defer p.mu.Unlock()
	now := time.Now()
	if perr := p.ready(id); perr != nil {
		return nil, perr
	}
	gone := fail(CodeBackupGone, "the earlier packages are not on this server any more")
	if !idPattern.MatchString(a.ChangeID) {
		return nil, gone
	}
	was, err := readRecord(filepath.Join(p.changes(), a.ChangeID))
	if err != nil || was.State != stateDone || was.Backup == "" || now.Unix() >= was.Until {
		return nil, gone
	}
	early, cancel := context.WithTimeout(ctx, RollbackTime)
	defer cancel()
	pr, perr := p.inspect(early, Args{Path: was.Path, Operation: opRollback})
	if perr != nil {
		return nil, perr
	}
	defer pr.Close()
	if pr.dev != was.Dev || pr.ino != was.Ino || digest(pr.manifest) != was.Manifest || digest(pr.lock) != was.NewLock {
		return nil, fail(CodeChanged, "composer.json or composer.lock changed after the update")
	}
	lock, err := readLimited(was.file("before.lock"), maxFile)
	if err != nil || digest(lock) != was.OldLock {
		return nil, gone
	}
	backup, err := os.Open(was.file(backupName))
	if err != nil {
		return nil, gone
	}
	defer backup.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, backup); err != nil || hex.EncodeToString(sum.Sum(nil)) != was.Backup {
		return nil, gone
	}
	if _, err := backup.Seek(0, io.SeekStart); err != nil {
		return nil, gone
	}
	// The worker gets a copy of it, and the disk must not be full afterwards.
	if st, err := backup.Stat(); err != nil || p.space(p.Dir) < st.Size()+freeRollback {
		return nil, fail(CodeDiskFull, "there is not enough space to put the earlier packages back: a copy of the backup has to fit on the disk of the agent's state directory")
	}
	r := &run{p: p, pr: pr, before: pr.lock, after: lock,
		record: &record{ID: id, Undoes: was.ID, PHP: was.PHP, Manifest: was.Manifest, OldLock: was.NewLock, NewLock: was.OldLock, Laravel: was.Laravel}}
	done, perr := r.begin(now)
	if perr != nil {
		return nil, perr
	}
	defer done()
	return r.make(ctx, early, a.Check, func() *Error {
		// What somebody put into vendor after the update is in no backup.
		if _, perr := r.step(early, job{Step: stepSurvey}, nil, false, nil, nil); perr != nil {
			return perr
		}
		return r.unpack(early, backup)
	})
}

const backupName = "backup.tar.gz"

// begin checks what is left to check, counts the change and writes the record. done closes the log.
func (r *run) begin(now time.Time) (done func(), perr *Error) {
	p, pr := r.p, r.pr
	if d := pr.Deployment(); d != "" {
		return nil, fail(CodeDeployed, "a deployment brings this project to the server and would undo the update; update composer.lock in the repository")
	}
	st, err := pr.Stat(vendorDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fail(CodeUnsupported, "vendor cannot be read")
	}
	if err == nil && uint64(st.Dev) != pr.dev {
		return nil, fail(CodeUnsupported, "vendor is on another disk than the project")
	}
	if p.space(pr.Path) < freeProject {
		return nil, fail(CodeDiskFull, "less than 1 GB is free on the disk of the project")
	}
	if !p.settle(pr.Path) {
		return nil, fail(CodeBusy, "an earlier update of this project is not finished yet")
	}
	p.Prune(now)
	r.V, r.At, r.Path, r.Dev, r.Ino, r.Stage, r.Absent = 1, now.Unix(), pr.Path, pr.dev, pr.ino, stageName(), err != nil
	if r.served() {
		r.Outside = r.outside()
	}
	r.dir = filepath.Join(p.changes(), r.ID)
	if perr := take(p.limitsFile(), r.ID, pr.Path, now); perr != nil {
		return nil, perr
	}
	if err := os.MkdirAll(p.changes(), 0o700); err != nil {
		return nil, fail(CodeFailed, "cannot create %s", p.changes())
	}
	if err := os.Mkdir(r.dir, 0o700); err != nil {
		return nil, fail(CodeFailed, "this update was started before")
	}
	log, err := os.OpenFile(r.file("output.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fail(CodeFailed, "the output of Composer could not be stored")
	}
	r.log = &limited{w: log, left: maxLog}
	err = fsutil.WriteFileAtomic(r.file("before.lock"), r.before, 0o600)
	if err == nil {
		err = fsutil.WriteFileAtomic(r.file("after.lock"), r.after, 0o600)
	}
	if err != nil {
		log.Close()
		return nil, fail(CodeDiskFull, "the files of the update could not be stored on the server")
	}
	if perr := r.save(statePreparing); perr != nil {
		log.Close()
		return nil, perr
	}
	return func() { log.Close() }, nil
}

// space is what an ordinary user may still write to the disk of dir.
func (p *Planner) space(dir string) int64 {
	if p.free != nil {
		return p.free(dir)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0
	}
	return int64(min(st.Bavail, 1<<40)) * int64(st.Bsize) // #nosec G115
}

// served reports whether the web server hands out the project directory itself and not only public/ in it. In doubt it does.
func (r *run) served() bool {
	inside := false
	for _, s := range r.pr.sites {
		if _, ok := under(r.pr.Path, s.Root); ok {
			return true
		}
		if _, ok := under(s.Root, r.pr.Path); ok {
			inside = true
		}
	}
	return !inside
}

// outside is the nearest directory above the project that belongs to the same user and that no site serves. Packages being
// prepared there cannot be asked for. nil = there is none; an .htaccess file is then all that is in the way.
func (r *run) outside() *directory {
	// With SELinux a directory keeps the label of where it was made, and the web server could not read the packages.
	if b, err := os.ReadFile(filepath.Join(r.p.Root, "/sys/fs/selinux/enforce")); err == nil && strings.TrimSpace(string(b)) == "1" {
		return nil
	}
	for dir := filepath.Dir(r.pr.Path); ; dir = filepath.Dir(dir) {
		if _, ok := under(dir, r.pr.Root()); !ok {
			return nil
		}
		// Without any site the roots are not known. The scan root is most likely the home directory of the account.
		if len(r.pr.sites) == 0 && dir != r.pr.Root() {
			continue
		}
		if slices.ContainsFunc(r.pr.sites, func(s apps.Site) bool { _, ok := under(dir, s.Root); return ok }) {
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Lstat(dir, &st); err != nil || st.Uid != r.pr.owner.UID || uint64(st.Dev) != r.pr.dev || st.Mode&0o300 != 0o300 || badPath.MatchString(dir) {
			continue
		}
		return &directory{Path: dir, Dev: uint64(st.Dev), Ino: st.Ino}
	}
}

// inProject and prepared are the places of the new packages: where they are swapped, and where they are made.
func (r *run) inProject() string { return filepath.Join(r.Path, r.Stage) }

func (r *run) prepared() string {
	if r.Outside != nil {
		return filepath.Join(r.Outside.Path, r.Stage)
	}
	return r.inProject()
}

func (r *run) project() *directory { return &directory{r.Path, r.Dev, r.Ino} }

// parent is the directory the stage is made in.
func (r *run) parent() *directory {
	if r.Outside != nil {
		return r.Outside
	}
	return r.project()
}

// step runs the worker for one step of the change.
func (r *run) step(ctx context.Context, j job, write *directory, online bool, in io.Reader, out io.Writer) (*answer, *Error) {
	r.Steps++
	fmt.Fprintf(r.log, "== %s\n", j.Step)
	w := work{unit: fmt.Sprintf("%s-%d", r.ID, r.Steps), pr: r.pr, job: j, write: write, offline: !online, in: in, out: out, log: r.log}
	if online {
		w.allow = r.allow
	}
	a, perr := r.p.work(ctx, w)
	if perr != nil {
		if perr.Code == CodeFailed && perr.Message == messages[CodeFailed] && j.Composer == "" {
			perr.Message = "the step \"" + j.Step + "\" failed; its output is on the server"
		}
		known := []string{}
		for _, n := range perr.Packages {
			// The names are file names of the customer.
			if ValidName(n) && len(known) < 50 {
				known = append(known, n)
			}
		}
		perr.Packages = known
	}
	return a, perr
}

// stage looks at the directory a step made, for the steps that follow.
func (r *run) stage(dir string) (*directory, *Error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != r.pr.owner.UID || r.StageIno != 0 && st.Ino != r.StageIno {
		return nil, fail(CodeChanged, "the directory of the new packages was replaced meanwhile")
	}
	r.StageIno = st.Ino
	return &directory{dir, uint64(st.Dev), st.Ino}, nil
}

// prepare makes the backup and has Composer fill the stage. The project stays as it is.
func (r *run) prepare(ctx context.Context, next *Lock, dev bool) *Error {
	var was loader
	if !r.Absent {
		a, perr := r.backup(ctx)
		if perr != nil {
			return perr
		}
		was = a.Loader
	}
	stage, perr := r.open(ctx)
	if perr != nil {
		return perr
	}
	j := r.pr.composerJob(r.composer, OpInstall, r.after)
	j.Step, j.Stage, j.NoDev, j.Loader, j.Autoload = stepInstall, stage.Path, !dev, was, r.Outside == nil
	if _, perr := r.step(ctx, j, stage, true, nil, nil); perr != nil {
		return perr
	}
	if r.Outside != nil {
		if stage, perr = r.move(ctx); perr != nil {
			return perr
		}
		// The autoloader has paths relative to the project.
		j.Step, j.Stage, j.Autoload = stepAutoload, stage.Path, true
		if _, perr := r.step(ctx, j, stage, false, nil, nil); perr != nil {
			return perr
		}
	}
	// Composer ran together with files of the customer. What it says is not enough.
	b, err := r.pr.ReadFile(r.Stage+"/composer/installed.json", maxFile)
	if err != nil {
		return fail(CodeFailed, "Composer did not install the packages")
	}
	installed, err := ParseLock(ctx, b)
	if err != nil || len(diff(installed, next, dev)) > 0 {
		return fail(CodeFailed, "Composer installed other packages than the preview shows")
	}
	if _, err := r.pr.Stat(r.Stage + "/autoload.php"); err != nil {
		return fail(CodeFailed, "Composer did not make an autoloader")
	}
	return nil
}

func (r *run) open(ctx context.Context) (*directory, *Error) {
	if _, perr := r.step(ctx, job{Step: stepOpen, Stage: r.prepared()}, r.parent(), false, nil, nil); perr != nil {
		return nil, perr
	}
	stage, perr := r.stage(r.prepared())
	if perr == nil {
		perr = r.save(r.State)
	}
	return stage, perr
}

func (r *run) move(ctx context.Context) (*directory, *Error) {
	if _, perr := r.step(ctx, job{Step: stepMove, Stage: r.prepared(), To: r.inProject()}, r.Outside, false, nil, nil); perr != nil {
		return nil, perr
	}
	return r.stage(r.inProject())
}

// unpack fills the stage from a backup instead.
func (r *run) unpack(ctx context.Context, backup io.Reader) *Error {
	stage, perr := r.open(ctx)
	if perr != nil {
		return perr
	}
	if _, perr := r.step(ctx, job{Step: stepUnpack, Stage: stage.Path}, stage, false, backup, nil); perr != nil {
		return perr
	}
	if r.Outside != nil {
		_, perr = r.move(ctx)
	}
	return perr
}

// backup stores what the worker reads from the project. It is never opened by root.
func (r *run) backup(ctx context.Context) (*answer, *Error) {
	room := min(maxBackup, r.p.space(r.dir)-freeState, maxBackups-r.p.stored())
	if room <= 0 {
		return nil, fail(CodeDiskFull, "there is not enough space for the backup: 5 GB have to stay free where the agent keeps it")
	}
	f, err := os.OpenFile(r.file(backupName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fail(CodeDiskFull, "the backup could not be stored")
	}
	defer f.Close()
	sum := sha256.New()
	out := &capped{w: io.MultiWriter(f, sum), left: room}
	a, perr := r.step(ctx, job{Step: stepBackup}, nil, false, nil, out)
	switch {
	case out.full && room < maxBackup:
		return nil, fail(CodeDiskFull, "there is not enough space for the backup of vendor")
	case out.full:
		return nil, fail(CodeTooLarge, "the backup of vendor is larger than 1 GB")
	case out.err != nil:
		return nil, fail(CodeDiskFull, "the backup could not be stored")
	case perr != nil:
		return nil, perr
	}
	if err := f.Sync(); err != nil {
		return nil, fail(CodeDiskFull, "the backup could not be stored")
	}
	r.Backup = hex.EncodeToString(sum.Sum(nil))
	return a, nil
}

// capped stops at a limit, unlike limited.
type capped struct {
	w    io.Writer
	left int64
	full bool
	err  error
}

func (c *capped) Write(b []byte) (int, error) {
	if c.left -= int64(len(b)); c.left < 0 {
		c.full = true
		return 0, errTooLarge
	}
	n, err := c.w.Write(b)
	c.err = err
	return n, err
}

// make carries the change out. early ends the preparation; after the swap only ctx would be left, and not even that one
// counts: a site is never left half way because the agent is stopped.
func (r *run) make(ctx, early context.Context, extra string, prepare func() *Error) (*Outcome, *Error) {
	late := context.WithoutCancel(ctx)
	r.Check = extra
	if perr := prepare(); perr != nil {
		return nil, r.giveUp(late, perr)
	}
	res := &Outcome{ChangeID: r.ID, Pages: r.p.pages(early, r.pr, extra)}
	switch {
	case len(res.Pages) == 0:
		res.Pages, res.Unchecked = []Page{}, UncheckedNoSite
	case frozen(r.p.Root, r.PHP, r.pr.owner):
		res.Unchecked = UncheckedOPcache
	}
	if early.Err() != nil {
		return nil, r.giveUp(late, fail(CodeTimeout, "the agent was stopped or it took too long"))
	}
	if perr := r.save(statePlacing); perr != nil {
		return nil, r.giveUp(late, perr)
	}
	a, perr := r.step(late, job{Step: stepPlace, Stage: r.inProject(), Lock: r.after, WantManifest: r.Manifest, WantLock: r.OldLock, Swap: true, Carry: true,
		Caches: r.caches()}, r.project(), false, nil, nil)
	if perr != nil {
		if r.swapped() {
			return nil, r.putBack(late, perr)
		}
		return nil, r.giveUp(late, perr)
	}
	res.Migrations = a.Migrations && r.Undoes == ""
	if r.p.broken(late, res.Pages) {
		perr := r.putBack(late, fail(CodeRolledBack, "the site stopped working after the change; the earlier packages are back"))
		if perr.Code == CodeRolledBack {
			r.p.restored(late, res.Pages)
		}
		return res, perr
	}
	r.keep()
	res.BackupUntil = r.Until
	// Should this fail, the record says that the change is to be undone, and the next start of the agent would do so.
	if perr := r.save(stateFinishing); perr != nil {
		return nil, r.putBack(late, perr)
	}
	r.finish(late)
	return res, nil
}

// keep sets how long the earlier packages can be put back.
func (r *run) keep() {
	if r.Backup != "" {
		r.Until = time.Unix(r.At, 0).Add(BackupLife).Unix()
	}
}

func (r *run) caches() []string {
	if !r.Laravel {
		return nil
	}
	return []string{"bootstrap/cache/packages.php", "bootstrap/cache/services.php"}
}

// swapped reports whether vendor is the directory this change made.
func (r *run) swapped() bool {
	st, err := r.pr.Stat(vendorDir)
	return err == nil && r.StageIno != 0 && st.Ino == r.StageIno
}

// remove has the worker delete what the change left: a process of root must not delete in a directory of a customer.
func (r *run) remove(ctx context.Context) *Error {
	_, perr := r.step(ctx, job{Step: stepRemove, Stage: r.inProject()}, r.project(), false, nil, nil)
	if perr == nil && r.Outside != nil {
		_, perr = r.step(ctx, job{Step: stepRemove, Stage: r.prepared()}, r.Outside, false, nil, nil)
	}
	return perr
}

// giveUp ends a change that did not get to the swap.
func (r *run) giveUp(ctx context.Context, why *Error) *Error {
	r.Code, r.Backup = why.Code, ""
	_ = os.Remove(r.file(backupName))
	if perr := r.remove(ctx); perr != nil {
		r.p.Log.Warn("the directory of an update is left behind; the next start of the agent deletes it", "path", r.prepared(), "err", perr)
		_ = r.save(statePreparing)
		return why
	}
	_ = r.save(stateFailed)
	return why
}

// putBack swaps the earlier packages in again and writes the earlier composer.lock.
func (r *run) putBack(ctx context.Context, why *Error) *Error {
	r.Code = why.Code
	_ = r.save(stateUndoing) // a full disk must not keep the site broken
	if perr := r.undo(ctx); perr != nil {
		r.p.Log.Error("the earlier packages could not be put back", "project", r.Path, "earlier_packages", r.inProject(), "err", perr)
		r.UndoFailed = true
		_ = r.save(stateUndoing)
		// What follows the semicolon is only true when this works.
		happened, _, _ := strings.Cut(why.Message, ";")
		if !r.swapped() {
			return fail(CodeUndoFailed, "%s. The new packages are not in vendor any more, "+onlyLock+": %s", happened, perr.Message)
		}
		return fail(CodeUndoFailed, "%s, and the earlier packages could not be put back: %s. They are in %s in the project", happened, perr.Message, r.Stage)
	}
	r.Backup = ""
	_ = os.Remove(r.file(backupName))
	if perr := r.remove(ctx); perr != nil {
		r.p.Log.Warn("the directory of an update is left behind; the next start of the agent deletes it", "path", r.inProject(), "err", perr)
		return why
	}
	_ = r.save(stateUndone)
	return why
}

// onlyLock is the part of a message the panel knows this case by: whoever followed the other message would put the packages
// that broke the site in place again.
const onlyLock = "only composer.lock could not be written back"

// leave ends a change whose earlier packages could not be put back. Doing it much later, or when the site works with the new
// packages, would undo what a person did meanwhile, and bring vulnerable versions back. The backup stays until Prune deletes it.
func (r *run) leave(ctx context.Context, works bool) *Error {
	r.Code = CodeUndoFailed
	if !works && !r.swapped() {
		r.p.Log.Error("composer.lock could not be written back; the agent does not try it again", "project", r.Path, "earlier_file", r.file("before.lock"))
		// What is left of ours are the new packages. Another directory of that name is not ours to delete.
		if st, err := r.pr.Stat(r.Stage); err == nil && st.Ino == r.StageIno {
			if perr := r.remove(ctx); perr != nil {
				r.p.Log.Warn("the new packages are left behind; the agent tries again to delete them", "path", r.inProject(), "err", perr)
				return fail(CodeUndoFailed, "%s", onlyLock)
			}
		}
		_ = r.save(stateFailed)
		return fail(CodeUndoFailed, "the new packages are not in vendor any more, "+onlyLock+" within a day")
	}
	if !works {
		r.p.Log.Error("the earlier packages could not be put back; the agent does not try it again", "project", r.Path, "earlier_packages", r.inProject())
		_ = r.save(stateFailed)
		return fail(CodeUndoFailed, "the earlier packages could not be put back within a day, and the agent does not try it again. They are in %s in the project", r.Stage)
	}
	r.p.Log.Warn("the site works with the new packages, so the earlier ones are not put back any more", "project", r.Path)
	if perr := r.remove(ctx); perr != nil {
		r.p.Log.Warn("the earlier vendor directory is left behind; the agent tries again to delete it", "path", r.inProject(), "err", perr)
	} else {
		_ = r.save(stateFailed)
	}
	return fail(CodeUndoFailed, "the site works with the new packages, so the earlier ones are not put back any more")
}

// repaired reports whether the site works with the new packages: every page that was asked for when they were put in place.
func (r *run) repaired(ctx context.Context) bool {
	if !r.swapped() {
		return false
	}
	pages := r.p.pages(ctx, r.pr, r.Check)
	for _, pg := range pages {
		if !works(pg.Before) {
			return false
		}
	}
	return len(pages) > 0 && !r.p.broken(ctx, pages)
}

func (r *run) undo(ctx context.Context) *Error {
	lock, err := r.pr.ReadFile("composer.lock", maxFile)
	if d := digest(lock); err != nil || d != r.OldLock && d != r.NewLock {
		return fail(CodeChanged, "somebody changed composer.lock meanwhile")
	}
	j := job{Step: stepPlace, Stage: r.inProject(), Lock: r.before, Swap: r.swapped(), Absent: r.Absent, Caches: r.caches()}
	if j.Swap && !r.Absent {
		if _, err := r.pr.Stat(r.Stage); err != nil {
			return fail(CodeBackupGone, "the directory with the earlier packages is gone")
		}
	}
	_, perr := r.step(ctx, j, r.project(), false, nil, nil)
	if perr == nil && r.swapped() {
		perr = fail(CodeFailed, "vendor still is the new directory")
	}
	return perr
}

// finish deletes the earlier vendor directory of a change that stays. The backup a rollback was made from is used up.
func (r *run) finish(ctx context.Context) {
	if r.Undoes != "" {
		if was, err := readRecord(filepath.Join(r.p.changes(), r.Undoes)); err == nil && was.State == stateDone {
			if perr := was.save(stateReverted); perr != nil {
				r.p.Log.Warn("cannot store that an update was put back", "id", was.ID, "err", perr)
			}
			_ = os.Remove(was.file(backupName))
		}
	}
	if perr := r.remove(ctx); perr != nil {
		r.p.Log.Warn("the earlier vendor directory is left behind; the next start of the agent deletes it", "path", r.inProject(), "err", perr)
		return
	}
	if perr := r.save(stateDone); perr != nil {
		r.p.Log.Warn("cannot store that an update is done", "id", r.ID, "err", perr)
	}
}

// Recovered is the end of a change the agent was stopped in.
type Recovered struct {
	ID      string
	Outcome *Outcome // the change stays
	Err     *Error
}

// Recover finishes or undoes what an earlier process of the agent was in the middle of. pending reports whether something is
// left that should be tried again.
func (p *Planner) Recover(ctx context.Context) (list []Recovered, pending bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entries, _ := os.ReadDir(p.changes())
	for _, e := range entries {
		rec, err := readRecord(filepath.Join(p.changes(), e.Name()))
		if err != nil || rec.finished() {
			continue
		}
		if p.sandbox.support() != "" {
			return list, true
		}
		res, ok := p.recover(ctx, rec)
		if !ok {
			pending = true
			continue
		}
		list = append(list, res)
	}
	return list, pending
}

// settle finishes what an earlier change of the project left behind.
func (p *Planner) settle(path string) bool {
	entries, _ := os.ReadDir(p.changes())
	ok := true
	for _, e := range entries {
		if rec, err := readRecord(filepath.Join(p.changes(), e.Name())); err == nil && !rec.finished() && rec.Path == path {
			_, done := p.recover(context.Background(), rec)
			ok = ok && done
		}
	}
	return ok
}

func (p *Planner) recover(ctx context.Context, rec *record) (Recovered, bool) {
	res := Recovered{ID: rec.ID}
	log, err := os.OpenFile(rec.file("output.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return res, false
	}
	defer log.Close()
	pr, perr := p.inspect(ctx, Args{Path: rec.Path, Operation: opRollback})
	if perr == nil && (pr.dev != rec.Dev || pr.ino != rec.Ino) {
		pr.Close()
		perr = fail(CodeChanged, "the project directory was replaced")
	}
	if perr != nil {
		if time.Since(time.Unix(rec.At, 0)) < 24*time.Hour {
			return res, false // a disk that is not mounted yet, for one
		}
		p.Log.Warn("an unfinished update of a project that is gone is given up", "id", rec.ID, "project", rec.Path, "err", perr)
		rec.Code = perr.Code
		_ = rec.save(stateFailed)
		res.Err = fail(CodeInterrupted, "the agent was stopped during the update, and the project is not there any more")
		return res, true
	}
	defer pr.Close()
	// A log of its own size again: the one before counts to an agent that is gone.
	r := &run{record: rec, p: p, pr: pr, log: &limited{w: log, left: maxLog / 4}}
	r.Steps += 100 // no unit of this name was running before
	p.Log.Info("finishing an update the agent was stopped in", "id", rec.ID, "project", rec.Path, "state", rec.State)
	state := rec.State
	why := fail(cmp.Or(rec.Code, CodeInterrupted), "the agent was stopped during the update; the project is as it was before")
	switch {
	case state == stateFinishing:
		r.finish(ctx)
		res.Outcome = &Outcome{ChangeID: rec.ID, Pages: []Page{}, BackupUntil: rec.Until}
	case state == statePreparing, state == statePlacing && !r.swapped() && r.lockIs(rec.OldLock):
		res.Err = r.giveUp(ctx, why)
	default:
		if r.before, err = readLimited(rec.file("before.lock"), maxFile); err != nil || digest(r.before) != rec.OldLock {
			return res, false
		}
		late := time.Since(time.Unix(rec.At, 0)) >= undoTime
		fixed := (rec.UndoFailed || late) && r.repaired(ctx)
		switch {
		case rec.UndoFailed && (fixed || late):
			res.Err = r.leave(ctx, fixed)
		case fixed && r.lockIs(rec.NewLock):
			// The agent was away for a day, and the site does well with the new packages.
			r.keep()
			if perr := r.save(stateFinishing); perr != nil {
				return res, false
			}
			r.finish(ctx)
			res.Outcome = &Outcome{ChangeID: rec.ID, Pages: []Page{}, BackupUntil: rec.Until}
		default:
			res.Err = r.putBack(ctx, why)
		}
	}
	return res, rec.finished()
}

func (r *run) lockIs(want string) bool {
	b, err := r.pr.ReadFile("composer.lock", maxFile)
	return err == nil && digest(b) == want
}

// stored is the size of all backups.
func (p *Planner) stored() (n int64) {
	files, _ := filepath.Glob(filepath.Join(p.changes(), "*", backupName))
	for _, f := range files {
		if st, err := os.Lstat(f); err == nil {
			n += st.Size()
		}
	}
	return n
}

// Prune deletes the backups that are too old or too many, with everything that belongs to them.
func (p *Planner) Prune(now time.Time) {
	entries, _ := os.ReadDir(p.changes())
	var list []*record
	for _, e := range entries {
		dir := filepath.Join(p.changes(), e.Name())
		rec, err := readRecord(dir)
		if err != nil {
			// Without a record nothing was started. A young one is being made right now.
			if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > time.Hour {
				_ = os.RemoveAll(dir)
			}
			continue
		}
		if rec.finished() {
			list = append(list, rec)
		}
	}
	slices.SortFunc(list, func(a, b *record) int { return cmp.Or(cmp.Compare(b.At, a.At), strings.Compare(b.ID, a.ID)) })
	perProject, others := map[string]int{}, 0
	for _, r := range list {
		var many bool
		if _, err := os.Lstat(r.file(backupName)); err == nil {
			perProject[r.Path]++
			many = perProject[r.Path] > keepBackups
		} else {
			others++
			many = others > keepRecords
		}
		if many || now.Sub(time.Unix(r.At, 0)) >= BackupLife {
			_ = os.RemoveAll(r.dir)
		}
	}
}

// checkPattern is an address of the site without a host: the request goes to this server and nowhere else.
var checkPattern = regexp.MustCompile(`^/[A-Za-z0-9\-._~!$&'()*+,;=:@%/?]*$`)

// ValidCheck reports whether s can be the additional address that is asked for.
func ValidCheck(s string) bool {
	return len(s) <= 500 && checkPattern.MatchString(s) && !strings.HasPrefix(s, "//")
}

// ValidID reports whether s can be the id of a plan or a change.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// ValidDigest reports whether s can be the digest of a plan.
func ValidDigest(s string) bool { return sha256Hex.MatchString(s) }
