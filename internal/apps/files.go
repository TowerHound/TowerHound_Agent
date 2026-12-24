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
	// maxFileDepth bounds the directory levels below a project.
	maxFileDepth = 40
	// maxPending bounds the changed files remembered by name.
	maxPending = 5_000
	// Baselines of projects that are gone are kept this long, and at most this much of them.
	baselineAge   = 14 * 24 * time.Hour
	baselineBytes = 128 << 20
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
	Hash     string `json:"hash"`
	Reported bool   `json:"reported,omitempty"`
}

// baseline is the reference of one project. On disk: one line of JSON, then the records.
type baseline struct {
	V       int                    `json:"v"`
	Path    string                 `json:"path"`
	Marker  string                 `json:"marker"`
	Since   int64                  `json:"since"`
	Pending map[string]pendingFile `json:"pending,omitempty"`
	// CoreHeld: the framework core differed in the last scan, but files of it were still young.
	CoreHeld bool `json:"core_held,omitempty"`

	files map[fileKey]record
}

const (
	baselineVersion = 1
	recordBytes     = 8 + 16 + 16
)

func (b *baseline) save(file string) error {
	head, err := json.Marshal(b)
	if err != nil {
		return err
	}
	buf := make([]byte, 0, len(head)+1+len(b.files)*recordBytes)
	buf = append(append(buf, head...), '\n')
	for k, r := range b.files {
		buf = append(append(append(buf, k[:]...), r.stat[:]...), r.content[:]...)
	}
	return fsutil.WriteFileAtomic(file, buf, 0o600)
}

// loadBaseline returns nil when there is none that can be used.
func loadBaseline(file, project string) *baseline {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	head, rest, ok := bytes.Cut(raw, []byte{'\n'})
	b := &baseline{}
	if !ok || json.Unmarshal(head, b) != nil || b.V != baselineVersion || b.Path != project || len(rest)%recordBytes != 0 {
		return nil
	}
	b.files = make(map[fileKey]record, len(rest)/recordBytes)
	for ; len(rest) > 0; rest = rest[recordBytes:] {
		var k fileKey
		var r record
		copy(k[:], rest)
		copy(r.stat[:], rest[8:])
		copy(r.content[:], rest[24:])
		b.files[k] = r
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
	for _, e := range entries {
		if i, err := e.Info(); err == nil && !used[e.Name()] {
			list = append(list, unused{e.Name(), i.ModTime(), i.Size()})
		}
	}
	slices.SortFunc(list, func(a, b unused) int { return b.at.Compare(a.at) })
	total := int64(0)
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

	marker, deploys := a.deployMark(dirFD, app)
	next := &baseline{V: baselineVersion, Path: app.Path, Marker: marker, Since: now.Unix(), files: map[fileKey]record{}}
	var official map[string]bool
	if app.Type == TypeCodeIgniter3 {
		var young bool
		out.Core, official, young = checkCore(ctx, dirFD, a.lim.Settle)
		if out.Core != nil && out.Core.Changes.Total > 0 && young && (old == nil || !old.CoreHeld) {
			out.Core, next.CoreHeld = nil, true // being updated right now, or tampered with: the next scan tells
			out.Unchecked = append(out.Unchecked, CheckCore)
		}
	}
	unwatched := func() {
		out.Unchecked = append(out.Unchecked, CheckFiles)
		if next.CoreHeld && old != nil {
			old.CoreHeld = true
			_ = old.save(file)
		}
	}

	w := &fileWalk{a: a, ctx: ctx, typ: app.Type, project: app.at.path(), shown: app.Path, skip: official, old: old, next: next,
		left: a.lim.AppFiles, share: maxFiles - a.files, now: now}
	err := w.dir(dirFD, "", 0)
	a.files += len(next.files)
	if errors.Is(err, errTooMany) {
		return // Files stays nil: a project of this size is not watched
	}
	if again, _ := a.deployMark(dirFD, app); err != nil || again != marker {
		unwatched() // no time left, a file that cannot be read, or a deployment in progress
		return
	}

	if old == nil {
		if next.save(file) == nil {
			out.Files = &Files{Since: next.Since, Deploys: deploys, Packages: newChanges(nil), Code: newChanges(nil)}
		} else {
			out.Unchecked = append(out.Unchecked, CheckFiles)
		}
		return
	}

	deployed := old.Marker != marker
	if !deployed {
		next.Since = old.Since
	}
	next.Pending = map[string]pendingFile{}
	var packages, code []changed
	for _, c := range w.diff {
		before, known := old.Pending[c.path]
		group := &code
		if isPackageFile(c.path, app.Type) {
			group = &packages
		}
		if deployed {
			// A deployment does not clear what was reported before and is still there unchanged: a file that somebody
			// planted does not become legitimate because the site was updated.
			if !known || !before.Reported || before.Hash != c.hash.String() || group == &code && !deploys {
				continue
			}
		}
		report := known || c.at.After(now) || now.Sub(c.at) >= a.lim.Settle
		if report {
			*group = append(*group, c)
		}
		// The reference keeps the content from before.
		k := keyOf(c.path)
		if r, ok := old.files[k]; ok {
			next.files[k] = r
		} else {
			delete(next.files, k)
		}
		if len(next.Pending) < maxPending {
			next.Pending[c.path] = pendingFile{Hash: c.hash.String(), Reported: report}
		}
	}
	if next.save(file) != nil {
		out.Unchecked = append(out.Unchecked, CheckFiles)
		return
	}
	out.Files = &Files{Since: next.Since, Deploys: deploys, Packages: newChanges(packages), Code: newChanges(code)}
}

var (
	errTooMany = errors.New("the project has too many files")
	errNoShare = errors.New("the files left for this account are used up")
)

// fileWalk collects the PHP files of one project.
type fileWalk struct {
	a       *auditor
	ctx     context.Context
	typ     string
	project string          // real path
	shown   string          // reported path
	skip    map[string]bool // files checked against the official release
	old     *baseline       // nil: none
	next    *baseline
	diff    []changed
	entries int
	left    int // files this project may have
	share   int // files left for all projects of the account
	now     time.Time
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

func (w *fileWalk) enters(rel, name string) bool {
	switch {
	case strings.HasPrefix(name, "."):
		return false
	case strings.HasPrefix(rel, "vendor/"):
		return true
	case name == "vendor" && rel == "vendor":
		return true
	case skipNames[name], runtimeDirs[strings.ToLower(name)]:
		return false
	case rel == name && (name == "storage" && w.typ == TypeLaravel || name == "writable" && w.typ == TypeCodeIgniter4):
		return false
	}
	real := path.Join(w.project, rel)
	return !w.a.php[real] && !w.a.SkipDirs[real] && !w.a.excludedPath(real) && !w.a.excludedPath(path.Join(w.shown, rel))
}

func (w *fileWalk) dir(fd int, rel string, depth int) error {
	if depth > maxFileDepth {
		return errTooMany
	}
	var dirs, files []string
	limit := 10 * w.a.lim.AppFiles
	complete := eachEntry(fd, "", limit, func(name string, typ entryType) {
		switch sub := path.Join(rel, name); typ {
		case entryDir:
			if w.enters(sub, name) {
				dirs = append(dirs, name)
			}
		case entryFile:
			if phpFile.MatchString(name) && !w.skip[sub] && !composerLists.MatchString(sub) {
				files = append(files, name)
			}
		}
		w.entries++
	})
	if !complete || w.entries > limit {
		return errTooMany
	}
	for _, name := range files {
		w.a.rest(w.ctx)
		if err := w.ctx.Err(); err != nil {
			return err
		}
		if w.left, w.share = w.left-1, w.share-1; w.left < 0 {
			return errTooMany
		} else if w.share < 0 {
			return errNoShare
		}
		if err := w.file(fd, path.Join(rel, name), name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, name := range dirs {
		w.a.rest(w.ctx)
		if err := w.ctx.Err(); err != nil {
			return err
		}
		sub, err := openDir(fd, name)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, os.ErrPermission) {
				continue
			}
			return err
		}
		err = w.dir(sub, path.Join(rel, name), depth+1)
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
	var before record
	known := false
	if w.old != nil {
		before, known = w.old.files[k]
	}
	if known && before.stat == r.stat {
		w.next.files[k] = before
		return nil
	}
	if r.content, err = w.content(f, st.Size()); err != nil {
		return err
	}
	w.next.files[k] = r
	if w.old != nil && (!known || before.content != r.content) {
		w.diff = append(w.diff, changed{path: rel, added: !known, hash: r.content, at: changeTime(st)})
	}
	return nil
}

// content is the checksum of a file.
func (w *fileWalk) content(f io.Reader, size int64) (digest, error) {
	h := newDigest()
	_ = binary.Write(h, binary.LittleEndian, size)
	f = io.LimitReader(f, maxHashed)
	for {
		n, err := io.CopyN(h, f, 1<<20)
		w.a.rest(w.ctx)
		if err == io.EOF || err == nil && n == 0 {
			return sum(h), nil
		}
		if err == nil {
			err = w.ctx.Err()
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
func (a *auditor) deployMark(dirFD int, app *App) (mark string, always bool) {
	h := newDigest()
	add := func(name string, b []byte) {
		d := digestOf(b)
		h.Write([]byte(name))
		h.Write(d[:])
	}
	for _, f := range []string{"composer.lock", "vendor/composer/installed.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"} {
		if b, err := readFile(dirFD, f, DefaultLimits.FileBytes); err == nil {
			add(f, b)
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
