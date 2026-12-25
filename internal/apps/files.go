package apps

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// Files is what changed in a project since its last deployment. A deployment is recognized by the project's lock
// files, framework version, git commit, release directory and REVISION file: when one of them changes, the files found
// then are the new reference.
type Files struct {
	Since int64 `json:"since"` // when the reference was taken
	// Deploys: the project has a mark that every deployment changes (git, releases/, REVISION). Without one, files
	// uploaded over the old ones cannot be told from files somebody tampered with.
	Deploys  bool    `json:"deploys"`
	Packages Changes `json:"packages"` // installed packages and the framework: nobody edits these by hand
	Code     Changes `json:"code"`     // everything else
}

const (
	// maxHashed bounds how much of one file is read for its checksum; its size counts as well.
	maxHashed = 16 << 20
	// maxFileDepth bounds the directory levels below a project; deeper ones are not looked at.
	maxFileDepth = 40
	// Baselines of projects that are gone are kept this long, and only while all baselines together stay below
	// baselineBytes. Those in use cannot reach it: Limits.Files bounds the records in them.
	baselineAge   = 14 * 24 * time.Hour
	baselineBytes = 160 << 20
)

type digest [16]byte

func (d digest) String() string { return hex.EncodeToString(d[:]) }

func newDigest() hash.Hash { return sha256.New() }

func sum(h hash.Hash) (d digest) {
	copy(d[:], h.Sum(nil))
	return d
}

func digestOf(b []byte) (d digest) {
	s := sha256.Sum256(b)
	copy(d[:], s[:])
	return d
}

// record is one PHP file: stat stands for size, times and inode, so an untouched file is not read again. The change
// time in it cannot be set by the owner of the file.
type record struct{ stat, content digest }

type fileKey [8]byte

func keyOf(rel string) (k fileKey) {
	d := digestOf([]byte(rel))
	copy(k[:], d[:])
	return k
}

// pendingFile is a file that differed in the last scan.
type pendingFile struct {
	hash     digest
	reported bool
}

// baseline is the reference of one project. On disk: one line of JSON, then the records of files and pending. Every file
// takes the same room, whatever its name: the names are chosen by the owner of the project.
type baseline struct {
	V      int    `json:"v"`
	Path   string `json:"path"`
	Marker string `json:"marker"`
	Since  int64  `json:"since"`
	Files  int    `json:"files"` // number of records
	// Held: a file was so young in the last scan that a deployment could still have been running. It is only waited for
	// once, or a file that gets a new name before every scan would never be reported.
	Held bool `json:"held,omitempty"`
	// CoreHeld is the same for the framework core; CoreFound: a difference in it was reported.
	CoreHeld  bool `json:"core_held,omitempty"`
	CoreFound bool `json:"core_found,omitempty"`
	// CoreOnly: the files are not watched, only the two above are remembered.
	CoreOnly bool `json:"core_only,omitempty"`

	files   map[fileKey]record
	pending map[fileKey]pendingFile
}

const (
	baselineVersion = 2
	keyBytes        = len(fileKey{})
	digestBytes     = len(digest{})
	recordBytes     = keyBytes + 2*digestBytes
	pendingBytes    = keyBytes + digestBytes + 1
	// maxBaseline is more than a project within the limits needs.
	maxBaseline = 16 << 20
)

// reported tells whether a changed file was reported and has not been undone.
func (b *baseline) reported() bool {
	for _, p := range b.pending {
		if p.reported {
			return true
		}
	}
	return false
}

func (b *baseline) save(file string) error {
	b.Files = len(b.files)
	head, err := json.Marshal(b)
	if err != nil {
		return err
	}
	buf := make([]byte, 0, len(head)+1+len(b.files)*recordBytes+len(b.pending)*pendingBytes)
	buf = append(append(buf, head...), '\n')
	for k, r := range b.files {
		buf = append(append(append(buf, k[:]...), r.stat[:]...), r.content[:]...)
	}
	for k, p := range b.pending {
		buf = append(append(buf, k[:]...), p.hash[:]...)
		if p.reported {
			buf = append(buf, 1)
		} else {
			buf = append(buf, 0)
		}
	}
	return fsutil.WriteFileAtomic(file, buf, 0o600)
}

// loadBaseline returns nil when there is none that can be used.
func loadBaseline(file, project string) *baseline {
	if st, err := os.Stat(file); err != nil || st.Size() > maxBaseline {
		return nil
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	head, rest, ok := bytes.Cut(raw, []byte{'\n'})
	b := &baseline{}
	if !ok || json.Unmarshal(head, b) != nil || b.V != baselineVersion || b.Path != project ||
		b.Files < 0 || b.Files > len(rest)/recordBytes || (len(rest)-b.Files*recordBytes)%pendingBytes != 0 {
		return nil
	}
	records, rest := rest[:b.Files*recordBytes], rest[b.Files*recordBytes:]
	b.files = make(map[fileKey]record, b.Files)
	for ; len(records) > 0; records = records[recordBytes:] {
		var k fileKey
		var r record
		copy(k[:], records)
		copy(r.stat[:], records[keyBytes:])
		copy(r.content[:], records[keyBytes+digestBytes:])
		b.files[k] = r
	}
	b.pending = make(map[fileKey]pendingFile, len(rest)/pendingBytes)
	for ; len(rest) > 0; rest = rest[pendingBytes:] {
		var k fileKey
		p := pendingFile{reported: rest[pendingBytes-1] == 1}
		copy(k[:], rest)
		copy(p.hash[:], rest[keyBytes:])
		b.pending[k] = p
	}
	return b
}

// pruneBaselines removes the baselines of projects that were not seen for a while, and the oldest ones when there are
// too many: an account that keeps renaming its projects must not fill the disk.
func pruneBaselines(dir string, used map[string]bool, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type unused struct {
		name string
		at   time.Time
		size int64
	}
	var list []unused
	total := int64(0)
	for _, e := range entries {
		if i, err := e.Info(); err != nil {
			continue
		} else if used[e.Name()] {
			total += i.Size()
		} else {
			list = append(list, unused{e.Name(), i.ModTime(), i.Size()})
		}
	}
	slices.SortFunc(list, func(a, b unused) int { return b.at.Compare(a.at) })
	for _, u := range list {
		if total += u.size; now.Sub(u.at) > baselineAge || total > baselineBytes {
			_ = os.Remove(filepath.Join(dir, u.name))
		}
	}
}

// checkFiles compares the PHP files of a project with its baseline and the CodeIgniter 3 core with the official release.
func (a *auditor) checkFiles(ctx context.Context, dirFD int, app *App, maxFiles int, out *Audit) {
	name := digestOf([]byte(app.Path)).String()
	file := filepath.Join(a.StateDir, name)
	a.seen[name] = true
	old := loadBaseline(file, app.Path)
	now := time.Now()

	marker, deploys := a.deployMark(ctx, dirFD, app)
	next := &baseline{V: baselineVersion, Path: app.Path, Marker: marker, Since: now.Unix(), files: map[fileKey]record{}, pending: map[fileKey]pendingFile{}}
	var official map[fileKey]bool
	if app.Type == TypeCodeIgniter3 {
		official = a.checkCoreAgain(ctx, dirFD, old, next, out)
	}
	// unwatched keeps the reference for the next scan.
	keep := old
	unwatched := func(unchecked bool) {
		if unchecked {
			out.Unchecked = append(out.Unchecked, CheckFiles)
		}
		if keep == nil {
			keep = &baseline{V: baselineVersion, Path: app.Path, CoreOnly: true}
		}
		if keep.CoreHeld != next.CoreHeld || keep.CoreFound != next.CoreFound {
			keep.CoreHeld, keep.CoreFound = next.CoreHeld, next.CoreFound
			_ = keep.save(file)
		}
	}
	if old != nil && old.CoreOnly {
		old = nil
	}

	w := &fileWalk{a: a, ctx: ctx, typ: app.Type, project: app.at.path(), shown: app.Path, skip: official, old: old, next: next,
		left: a.lim.AppFiles, dirsLeft: a.lim.AppFiles, share: maxFiles - a.files, now: now, deploys: deploys, deployed: old != nil && old.Marker != marker}
	err := w.dir(dirFD, "", 0, false)
	a.files += a.lim.AppFiles - w.left
	if errors.Is(err, errTooMany) {
		// Files stays nil: a project of this size is not watched. Files that were reported do not go away by adding others.
		unwatched(old != nil && old.reported())
		return
	}
	if again, _ := a.deployMark(ctx, dirFD, app); err != nil || again != marker {
		unwatched(true) // no time left, a file that cannot be read, or a deployment in progress
		return
	}
	if old != nil && !w.deployed {
		next.Since = old.Since
	}
	if next.save(file) != nil {
		out.Unchecked = append(out.Unchecked, CheckFiles)
		return
	}
	out.Files = &Files{Since: next.Since, Deploys: deploys, Packages: w.packages.changes(), Code: w.code.changes()}
}

// checkCoreAgain runs checkCore and decides what of its result is reported. It returns the files that need no other check.
func (a *auditor) checkCoreAgain(ctx context.Context, dirFD int, old, next *baseline, out *Audit) map[fileKey]bool {
	core, official, young, complete := a.checkCore(ctx, dirFD)
	held, found := old != nil && old.CoreHeld, old != nil && old.CoreFound
	unknown := false
	switch {
	case core == nil || !core.Known:
		// Nothing to compare with. Another version number in the file does not undo a difference that was reported.
		unknown = found && (core != nil || hasDir(dirFD, "system/core"))
		next.CoreFound = unknown
	case core.Changes.Total > 0:
		unknown = young && !held // being updated right now, or tampered with: the next scan tells
		next.CoreHeld, next.CoreFound = young, found || !unknown
	case !complete:
		unknown = true
		next.CoreHeld, next.CoreFound = held, found
	}
	if unknown {
		core = nil
		out.Unchecked = append(out.Unchecked, CheckCore)
	}
	out.Core = core
	return official
}

func hasDir(dirFD int, rel string) bool {
	fd, err := openBeneath(dirFD, rel)
	if err == nil {
		syscall.Close(fd)
	}
	return err == nil
}

var (
	errTooMany = errors.New("the project has too many files")
	errNoShare = errors.New("the files left for this account are used up")
)

// fileWalk collects the PHP files of one project. Its memory is bounded by the number of files, not by their names.
type fileWalk struct {
	a        *auditor
	ctx      context.Context
	typ      string
	project  string           // real path
	shown    string           // reported path
	skip     map[fileKey]bool // files checked against the official release
	old      *baseline        // nil: none
	next     *baseline
	deploys  bool // see Files.Deploys
	deployed bool // since the last scan
	packages tally
	code     tally
	entries  int
	left     int // files this project may have
	dirsLeft int // directories this project may have
	share    int // files left for all projects of the account
	now      time.Time
}

// phpFile matches what a web server may be set up to run as PHP, and files that PHP code usually includes.
var phpFile = regexp.MustCompile(`(?i)\.(php[0-9]?|phtml|pht|phar|inc)$`)

// composerLists are written anew whenever Composer looks for classes, also between deployments. They only name files,
// and a file that is new is reported itself.
var composerLists = regexp.MustCompile(`^vendor/composer/(autoload_(classmap|static|psr4|namespaces|files)|installed|platform_check)\.php$`)

// runtimeDirs hold files that the application writes itself, by name in any place of the project's own code.
var runtimeDirs = map[string]bool{
	"cache": true, "caches": true, "tmp": true, "temp": true, "var": true, "runtime": true, "log": true, "logs": true,
	"session": true, "sessions": true, "templates_c": true, "generated": true, "compiled": true,
}

// enters reports whether a directory is looked at. inner: it belongs to another project, which has its own baseline. Only
// files that were found here before are looked at there: they do not go away because somebody puts a lock file next to them.
func (w *fileWalk) enters(rel, name string) (enter, inner bool) {
	switch {
	case strings.HasPrefix(name, "."):
		return false, false
	case strings.HasPrefix(rel, "vendor/"):
		return true, false
	case name == "vendor" && rel == "vendor":
		return true, false
	case skipNames[name], runtimeDirs[strings.ToLower(name)]:
		return false, false
	case rel == name && (name == "storage" && w.typ == TypeLaravel || name == "writable" && w.typ == TypeCodeIgniter4):
		return false, false
	}
	real := path.Join(w.project, rel)
	if w.a.SkipDirs[real] || w.a.excludedPath(real) || w.a.excludedPath(path.Join(w.shown, rel)) {
		return false, false
	}
	inner = w.a.php[real]
	return !inner || w.old != nil && len(w.old.pending) > 0, inner
}

func (w *fileWalk) dir(fd int, rel string, depth int, inner bool) error {
	type subdir struct {
		name  string
		inner bool
	}
	var dirs []subdir
	var files []string
	limit := 10 * w.a.lim.AppFiles
	complete := eachEntry(fd, "", limit, func(name string, typ entryType) {
		switch typ {
		case entryDir:
			if depth == maxFileDepth || w.dirsLeft < 0 {
				return
			}
			if enter, in := w.enters(path.Join(rel, name), name); enter {
				w.dirsLeft--
				dirs = append(dirs, subdir{name, inner || in})
			}
		case entryFile:
			if len(files) > w.left || !phpFile.MatchString(name) {
				return
			}
			sub := path.Join(rel, name)
			k := keyOf(sub)
			if inner {
				if _, known := w.old.pending[k]; !known {
					return
				}
			}
			if !w.skip[k] && !composerLists.MatchString(sub) {
				files = append(files, name)
			}
		}
		w.entries++
	})
	if !complete || w.entries > limit || w.dirsLeft < 0 || len(files) > w.left {
		return errTooMany
	}
	for _, name := range files {
		w.a.rest(w.ctx)
		if err := w.ctx.Err(); err != nil {
			return err
		}
		if w.share <= 0 {
			return errNoShare
		}
		w.left, w.share = w.left-1, w.share-1
		if err := w.file(fd, path.Join(rel, name), name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	files = nil
	for _, d := range dirs {
		w.a.rest(w.ctx)
		if err := w.ctx.Err(); err != nil {
			return err
		}
		sub, err := openDir(fd, d.name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, os.ErrPermission) {
				continue
			}
			return err
		}
		err = w.dir(sub, path.Join(rel, d.name), depth+1, d.inner)
		syscall.Close(sub)
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *fileWalk) file(dirFD int, rel, name string) error {
	f, st, err := openFileAt(dirFD, name)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EINVAL) || errors.Is(err, os.ErrPermission) {
			return nil // replaced by something else meanwhile, or not readable without root
		}
		return err
	}
	defer f.Close()
	k := keyOf(rel)
	r := record{stat: statDigest(st)}
	var reference record
	existed := false
	if w.old != nil {
		reference, existed = w.old.files[k]
	}
	if existed && reference.stat == r.stat {
		w.next.files[k] = reference
		return nil
	}
	if r.content, err = w.a.content(w.ctx, f, st.Size()); err != nil {
		return err
	}
	if w.old == nil || existed && reference.content == r.content {
		w.next.files[k] = r
		return nil
	}

	// The file is new or different.
	before, known := w.old.pending[k]
	group := &w.code
	if isPackageFile(rel, w.typ) {
		group = &w.packages
	}
	if w.deployed && (!before.reported || before.hash != r.content || group == &w.code && !w.deploys) {
		// A deployment explains it. It does not clear what was reported before and is still there unchanged: a file that
		// somebody planted does not become legitimate because the site was updated.
		w.next.files[k] = r
		return nil
	}
	at := changeTime(st)
	young := !known && !at.After(w.now) && w.now.Sub(at) < w.a.lim.Settle
	w.next.Held = w.next.Held || young
	report := !young || w.old.Held
	if report {
		group.add(rel, k, !existed, r.content, at)
	}
	// The reference keeps the content from before.
	if existed {
		w.next.files[k] = reference
	}
	w.next.pending[k] = pendingFile{hash: r.content, reported: report}
	return nil
}

// content is the checksum of a file.
func (a *auditor) content(ctx context.Context, f io.Reader, size int64) (digest, error) {
	h := newDigest()
	_ = binary.Write(h, binary.LittleEndian, size)
	f = io.LimitReader(f, maxHashed)
	for {
		n, err := io.CopyN(h, f, 1<<20)
		a.rest(ctx)
		if err == io.EOF || err == nil && n == 0 {
			return sum(h), nil
		}
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			return digest{}, err
		}
	}
}

func changeTime(st os.FileInfo) time.Time {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return time.Unix(s.Ctim.Unix())
	}
	return st.ModTime()
}

func statDigest(st os.FileInfo) digest {
	h := newDigest()
	v := []int64{st.Size(), st.ModTime().UnixNano(), changeTime(st).UnixNano()}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		v = append(v, int64(s.Dev), int64(s.Ino))
	}
	_ = binary.Write(h, binary.LittleEndian, v)
	return sum(h)
}

// isPackageFile: installed packages, or the framework where it is unpacked into the project. The files that Composer
// brings itself are not among them: another version of Composer has others.
func isPackageFile(rel, typ string) bool {
	if strings.HasPrefix(rel, "system/") {
		return typ == TypeCodeIgniter3 || typ == TypeCodeIgniter4
	}
	return strings.HasPrefix(rel, "vendor/") && rel != "vendor/autoload.php" &&
		!strings.HasPrefix(rel, "vendor/composer/") && !strings.HasPrefix(rel, "vendor/bin/")
}

// deployMark sums up what a deployment changes, and reports whether there is something that every deployment changes.
func (a *auditor) deployMark(ctx context.Context, dirFD int, app *App) (mark string, always bool) {
	h := newDigest()
	add := func(name string, b []byte) {
		d := digestOf(b)
		h.Write([]byte(name))
		h.Write(d[:])
	}
	for _, f := range []string{"composer.lock", "vendor/composer/installed.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"} {
		if lock, st, err := openFile(dirFD, f); err == nil {
			d, err := a.content(ctx, lock, st.Size())
			lock.Close()
			if err == nil {
				add(f, d[:])
			}
		}
	}
	for _, p := range app.Packages {
		if p.Name == pkgCodeIgniter3 || p.Name == pkgCodeIgniter4 {
			add("version", []byte(p.Version))
		}
	}
	if b, err := readFile(dirFD, "REVISION", 4096); err == nil {
		add("REVISION", b)
		always = true
	}
	if dir, name := path.Split(app.at.rel); path.Base(dir) == "releases" {
		add("release", []byte(name))
		always = true
	}
	commit := gitCommit(dirFD)
	// A project can be a part of the repository: "application" of CodeIgniter 3, "api" next to "web".
	for i, up := 0, path.Dir(app.at.rel); commit == "" && i < 3 && up != "." && up != "/"; i, up = i+1, path.Dir(up) {
		if fd, err := (location{app.at.root, up}).open(); err == nil {
			commit = gitCommit(fd)
			syscall.Close(fd)
		}
	}
	if commit != "" {
		add("git", []byte(commit))
		always = true
	}
	return sum(h).String(), always
}

var gitHash = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

// gitCommit reads the commit that is checked out from the files in .git; "" without one.
func gitCommit(dirFD int) string {
	head, err := readFile(dirFD, ".git/HEAD", 4096)
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(head))
	ref, ok := strings.CutPrefix(s, "ref: ")
	if !ok {
		if gitHash.MatchString(s) {
			return s
		}
		return ""
	}
	if !strings.HasPrefix(ref, "refs/") || len(ref) > 1024 {
		return ""
	}
	if b, err := readFile(dirFD, ".git/"+ref, 4096); err == nil {
		if s = strings.TrimSpace(string(b)); gitHash.MatchString(s) {
			return s
		}
		return ""
	}
	packed, err := readFile(dirFD, ".git/packed-refs", 4<<20)
	if err != nil {
		return ""
	}
	for line := range bytes.Lines(packed) {
		if hash, name, ok := strings.Cut(strings.TrimSpace(string(line)), " "); ok && name == ref && gitHash.MatchString(hash) {
			return hash
		}
	}
	return ""
}
