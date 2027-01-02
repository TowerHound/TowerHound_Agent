package packages

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// The steps of a change. Each one is a run of the worker of its own, with the least it needs:
//
//	backup    reads the project and writes it to stdout      no network, nothing writable
//	survey    looks for what would be lost in vendor         no network, nothing writable
//	open      makes the new directory of packages            no network, its parent is writable
//	install   Composer fills it                              internet, only the new directory is writable
//	autoload  Composer writes the autoloader in the project  no network, only the new directory is writable
//	unpack    fills it from a backup on stdin instead        no network, only the new directory is writable
//	move      takes it into the project                      no network, the parent of both is writable
//	place     swaps it with vendor and writes composer.lock  no network, the project is writable
//	remove    deletes what is left                           no network, the project (or the parent) is writable
//
// Composer runs in install and autoload only, so what a package does there reaches nothing but that package directory.
const (
	stepBackup   = "backup"
	stepSurvey   = "survey"
	stepOpen     = "open"
	stepInstall  = "install"
	stepAutoload = "autoload"
	stepUnpack   = "unpack"
	stepMove     = "move"
	stepPlace    = "place"
	stepRemove   = "remove"
)

const (
	// maxVendor is the most a vendor directory may hold to be backed up, and maxStage what a new one may grow to.
	maxVendor = 1 << 30
	maxStage  = 2 << 30
	// maxEntriesVendor bounds the files of a vendor directory.
	maxEntriesVendor = 1_000_000
	// Files people put into vendor themselves, such as an .htaccess that closes it.
	maxCarry     = 20
	maxCarrySize = 64 << 10
)

// stageName is the name of a new directory of packages. Nobody can guess it, should the web server serve the project.
var stagePattern = regexp.MustCompile(`^\.th-[0-9a-f]{32}$`)

func stageName() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return ".th-" + hex.EncodeToString(b)
}

// closed is in the way of a web server that reads .htaccess while packages are prepared below its document root.
const closed = "# TowerHound: packages being prepared\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n"

const vendorDir = "vendor"

func (w *worker) vendor() string { return filepath.Join(w.job.Expect.Project, vendorDir) }

func (w *worker) failed(err error) answer {
	fmt.Fprintln(w.log, err)
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return answer{Code: CodeDiskFull}
	case errors.Is(err, errTooLarge):
		return answer{Code: CodeTooLarge}
	}
	return answer{Code: CodeFailed}
}

var errTooLarge = errors.New("too large")

// ---- backup ----

// survey looks at the vendor directory before anything is made: what Composer did not put there would be lost, and what
// belongs to somebody else could not be deleted later. Before a backup, vendor also has to fit into one.
func (w *worker) survey(backup bool) answer {
	dir := w.vendor()
	st, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return answer{}
	}
	if err != nil || !st.IsDir() {
		return answer{Code: CodeUnsupported}
	}
	if sys := st.Sys().(*syscall.Stat_t); sys.Gid != w.job.Expect.GID && st.Mode().Perm()&0o007 == 0 && st.Mode().Perm()&0o070 != 0 {
		fmt.Fprintln(w.log, "vendor can be read by a group only that the new one could not be given")
		return answer{Code: CodeOwnerMismatch}
	}
	size, n := int64(0), 0
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Sys().(*syscall.Stat_t).Uid != w.job.Expect.UID {
			return errOwner
		}
		if info.Mode().IsRegular() {
			size += info.Size()
		}
		if n++; backup && (size > maxVendor || n > maxEntriesVendor) {
			return errTooLarge
		}
		return nil
	})
	if errors.Is(err, errOwner) {
		fmt.Fprintln(w.log, "vendor holds files of another user")
		return answer{Code: CodeOwnerMismatch}
	}
	if err != nil {
		return w.failed(err)
	}
	if own := append(looseFiles(dir), notInstalled(dir)...); len(own) > 0 {
		fmt.Fprintln(w.log, "in vendor, but not installed by Composer:", own)
		return answer{Code: CodeVendorOwn, Names: own}
	}
	return answer{Loader: loaderOf(dir)}
}

// runnable are names a web server may run as PHP, also with one more ending, and the file that tells PHP to run another one.
var runnable = regexp.MustCompile(`(?i)\.(php[0-9]*|phtml|pht|phps|phar)(\.|$)|^\.user\.ini$`)

// looseFiles lists what lies at the top of vendor and would not come along: carry takes small plain files only, and no program.
// A program there is nothing of Composer's, and a back door must not outlive an update by being copied.
func looseFiles(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var out []string
	n := 0
	for _, e := range entries {
		if e.IsDir() || e.Name() == "autoload.php" {
			continue
		}
		info, err := e.Info()
		if n++; n > maxCarry || err != nil || !info.Mode().IsRegular() || info.Size() > maxCarrySize || runnable.MatchString(e.Name()) {
			if len(out) < 50 {
				out = append(out, vendorDir+"/"+strings.ToLower(e.Name()))
			}
		}
	}
	return out
}

var errOwner = errors.New("file of another user")

// notInstalled lists what is in the place of a package below vendor and is none of installed.json. Somebody put it there by
// hand, and it would not come back with the packages.
func notInstalled(dir string) []string {
	b, err := readLimited(filepath.Join(dir, "composer/installed.json"), maxFile)
	if err != nil {
		return nil
	}
	lock, err := ParseLock(context.Background(), b)
	if err != nil {
		return nil
	}
	var out []string
	vendors, _ := os.ReadDir(dir)
	for _, v := range vendors {
		if !v.IsDir() || v.Name() == "bin" {
			continue
		}
		list, _ := os.ReadDir(filepath.Join(dir, v.Name()))
		for _, p := range list {
			name := strings.ToLower(v.Name() + "/" + p.Name())
			if _, ok := lock.Packages[name]; ok {
				continue
			}
			if v.Name() == "composer" && (!p.IsDir() || strings.HasPrefix(p.Name(), "tmp-")) {
				continue // Composer's own
			}
			if p.IsDir() && !hasFiles(filepath.Join(dir, v.Name(), p.Name())) || p.Type().IsRegular() && litter[path.Base(name)] {
				continue
			}
			if len(out) < 50 {
				out = append(out, name)
			}
		}
	}
	return out
}

// litter is what file managers leave everywhere and nobody misses.
var litter = map[string]bool{".ds_store": true, "thumbs.db": true, "desktop.ini": true, ".gitkeep": true}

// hasFiles reports whether there is anything but directories below dir.
func hasFiles(dir string) (found bool) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

var psr4Dir = regexp.MustCompile(`\$vendorDir \. '(/[^']+)'`)

// loaderOf reads from the files of the autoloader how it was made. They are read as text: running them would run the code of
// every package.
func loaderOf(vendor string) loader {
	read := func(name string) string {
		b, _ := readLimited(filepath.Join(vendor, "composer", name), maxFile)
		return string(b)
	}
	real, classes := read("autoload_real.php"), read("autoload_classmap.php")
	l := loader{Authoritative: strings.Contains(real, "setClassMapAuthoritative(true)"), APCu: strings.Contains(real, "setApcuPrefix(")}
	// An optimized class map also lists the classes that are found by their name without it.
	dirs, listed := 0, 0
	for _, m := range psr4Dir.FindAllStringSubmatch(read("autoload_psr4.php"), 200) {
		dirs++
		if strings.Contains(classes, "$vendorDir . '"+m[1]+"/") {
			listed++
		}
	}
	l.Optimize = l.Authoritative || dirs > 0 && listed*2 > dirs
	return l
}

// backupFiles are the files beside vendor that belong to a backup.
var backupFiles = []string{"composer.json", "composer.lock"}

// backup writes vendor and the two Composer files to out. Root stores the stream and never looks inside.
func (w *worker) backup(ctx context.Context, out io.Writer) error {
	z, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	t := tar.NewWriter(z)
	left := int64(maxVendor + 2*maxFile)
	add := func(name string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		full := filepath.Join(w.job.Expect.Project, name)
		info, err := os.Lstat(full)
		if err != nil {
			return err
		}
		link := ""
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			if link, err = os.Readlink(full); err != nil {
				return err
			}
		case info.IsDir(), info.Mode().IsRegular():
		default:
			return nil // a socket or a pipe is nothing of Composer's
		}
		h := &tar.Header{Name: name, Linkname: link, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime(), Format: tar.FormatPAX}
		switch {
		case link != "":
			h.Typeflag = tar.TypeSymlink
		case info.IsDir():
			h.Typeflag, h.Name = tar.TypeDir, name+"/"
		default:
			h.Typeflag, h.Size = tar.TypeReg, info.Size()
		}
		if left -= h.Size + 512; left < 0 {
			return errTooLarge
		}
		if err := t.WriteHeader(h); err != nil || h.Typeflag != tar.TypeReg {
			return err
		}
		f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.CopyN(t, f, h.Size) // a file that became shorter meanwhile is an error
		return err
	}
	for _, name := range backupFiles {
		if err := add(name); err != nil {
			return err
		}
	}
	err := filepath.WalkDir(w.vendor(), func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(w.job.Expect.Project, p)
		if err != nil {
			return err
		}
		return add(rel)
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := t.Close(); err != nil {
		return err
	}
	return z.Close()
}

// unpack puts the vendor directory of a backup into the stage. os.Root keeps every name inside it.
func (w *worker) unpack(ctx context.Context, in io.Reader) answer {
	root, err := os.OpenRoot(w.job.Stage)
	if err != nil {
		return w.failed(err)
	}
	defer root.Close()
	z, err := gzip.NewReader(in)
	if err != nil {
		return w.failed(err)
	}
	t := tar.NewReader(z)
	type dir struct {
		name string
		mode fs.FileMode
		at   time.Time
	}
	var dirs []dir
	var access func() error // the .htaccess file of vendor takes the place of ours when everything is there
	left := int64(maxStage)
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || ctx.Err() != nil {
			return w.failed(cmp.Or(err, ctx.Err()))
		}
		name, ok := strings.CutPrefix(path.Clean(h.Name), vendorDir+"/")
		if !ok {
			continue // vendor itself, which is the stage, and the Composer files: root has those
		}
		mode := fs.FileMode(h.Mode).Perm()
		switch h.Typeflag {
		case tar.TypeDir:
			if err = root.Mkdir(name, 0o700); err == nil {
				dirs = append(dirs, dir{name, mode, h.ModTime})
			}
		case tar.TypeSymlink:
			err = root.Symlink(h.Linkname, name)
		case tar.TypeReg:
			if left -= h.Size; left < 0 {
				return w.failed(errTooLarge)
			}
			if name == ".htaccess" && h.Size <= maxCarrySize {
				var b []byte
				b, err = io.ReadAll(t)
				access = func() error {
					return errors.Join(root.Remove(name), writeNew(root, name, bytes.NewReader(b), mode, h.ModTime))
				}
				break
			}
			err = writeNew(root, name, t, mode, h.ModTime)
		}
		if err != nil {
			return w.failed(err)
		}
	}
	if access != nil {
		if err := access(); err != nil {
			return w.failed(err)
		}
	}
	// Last, because a directory may be closed for writing and gets a new time with every file.
	for _, d := range slices.Backward(dirs) {
		if err := errors.Join(chmodDir(root, d.name, d.mode), root.Chtimes(d.name, d.at, d.at)); err != nil {
			return w.failed(err)
		}
	}
	return answer{}
}

// chmodDir takes the place of root.Chmod, which needs fchmodat2. The kernel of AlmaLinux 9 has that call, but its systemd does
// not know it and refuses it in here. Allowing it would open a way around RestrictSUIDSGID.
func chmodDir(root *os.Root, name string, mode fs.FileMode) error {
	d, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(d.Chmod(mode), d.Close())
}

func writeNew(root *os.Root, name string, r io.Reader, mode fs.FileMode, at time.Time) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err = errors.Join(err, f.Chmod(mode), f.Close()); err != nil {
		return err
	}
	return root.Chtimes(name, at, at)
}

// ---- preparing ----

// open makes the stage and tries there whether the file system can swap two directories at all.
func (w *worker) open() answer {
	s := w.job.Stage
	if err := os.Mkdir(s, 0o700); err != nil {
		return w.failed(err)
	}
	a, b := filepath.Join(s, "a"), filepath.Join(s, "b")
	if err := errors.Join(os.Mkdir(a, 0o700), os.Mkdir(b, 0o700)); err != nil {
		return w.failed(err)
	}
	if err := exchange(a, b); err != nil {
		fmt.Fprintln(w.log, "the file system cannot swap two directories:", err)
		return answer{Code: CodeUnsupported}
	}
	if err := errors.Join(os.Remove(a), os.Remove(b), os.WriteFile(filepath.Join(s, ".htaccess"), []byte(closed), 0o644)); err != nil {
		return w.failed(err)
	}
	return answer{}
}

// install has Composer fill the stage from composer.lock (stepInstall) or write the autoloader there (stepAutoload).
func (w *worker) install(ctx context.Context) answer {
	j := w.job
	if err := w.setUp(); err != nil {
		return w.failed(err)
	}
	// Composer names the directories of the project in the autoloader by where the project is, not its copy.
	w.cwd = j.Expect.Project
	w.env = append(w.env, "COMPOSER="+filepath.Join(w.dir, "composer.json"), "COMPOSER_VENDOR_DIR="+j.Stage)
	// Downloads go through the stage, which is on the disk and counts to the customer. The cache would be in memory.
	w.env = slices.DeleteFunc(w.env, func(e string) bool { return strings.HasPrefix(e, "COMPOSER_CACHE_DIR=") })
	w.env = append(w.env, "COMPOSER_CACHE_DIR=/dev/null")
	defer w.umask()()

	// stepAutoload installs as well and finds nothing to do: dump-autoload would leave vendor/composer/installed.php with the
	// way from the earlier place of the packages to the project.
	args := []string{"install", "--prefer-dist"}
	if j.Step == stepAutoload {
		// The lists of bad versions were asked for when the packages came; here is no network to ask again.
		args = append(args, "--no-blocking")
		w.env = append(w.env, "COMPOSER_DISABLE_NETWORK=1")
	}
	if !j.Autoload {
		args = append(args, "--no-autoloader")
	}
	if j.NoDev {
		args = append(args, "--no-dev")
	}
	if j.Autoload {
		for _, o := range []struct {
			on   bool
			name string
		}{{j.Loader.Optimize, "--optimize-autoloader"}, {j.Loader.Authoritative, "--classmap-authoritative"}, {j.Loader.APCu, "--apcu-autoloader"}} {
			if o.on {
				args = append(args, o.name)
			}
		}
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		for sleepFor(ctx, 2*time.Second) {
			if size(j.Stage) > maxStage {
				cancel(errTooLarge)
			}
		}
	}()
	code, _ := w.composer(ctx, args...)
	if errors.Is(context.Cause(ctx), errTooLarge) {
		code = CodeTooLarge
	}
	if code == CodeUnresolvable {
		code = CodeFailed // composer.lock itself is what does not fit
	}
	return answer{Code: code}
}

// umask gives new files the rights the vendor directory has now: a web server of another user has to read some of them.
func (w *worker) umask() (restore func()) {
	mask := 0o022
	if st, err := os.Lstat(w.vendor()); err == nil {
		mask = int(^st.Mode().Perm()&0o777) | 0o002
	}
	old := syscall.Umask(mask &^ 0o700)
	return func() { syscall.Umask(old) }
}

func sleepFor(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func size(dir string) (n int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

func (w *worker) move() answer {
	if err := os.Rename(w.job.Stage, w.job.To); err != nil {
		return w.failed(err)
	}
	return answer{}
}

// ---- placing ----

// place swaps the stage with vendor in one step, so that no request finds neither, and writes composer.lock.
func (w *worker) place() answer {
	j, vendor := w.job, w.vendor()
	for name, want := range map[string]string{"composer.json": j.WantManifest, "composer.lock": j.WantLock} {
		if want == "" {
			continue
		}
		if b, err := readLimited(filepath.Join(j.Expect.Project, name), maxFile); err != nil || digest(b) != want {
			fmt.Fprintln(w.log, name, "is not the one of the preview any more")
			return answer{Code: CodeStale}
		}
	}
	a := answer{}
	if j.Swap {
		if b, err := os.ReadFile(filepath.Join(j.Stage, ".htaccess")); err == nil && string(b) == closed {
			if err := os.Remove(filepath.Join(j.Stage, ".htaccess")); err != nil {
				return w.failed(err)
			}
		}
		if j.Carry {
			if err := carry(vendor, j.Stage); err != nil {
				return w.failed(err)
			}
			a.Migrations = newMigrations(vendor, j.Stage)
		}
		if err := w.swap(vendor); err != nil {
			return w.failed(err)
		}
	}
	// From here on a failure is undone by root, which knows by the number of vendor that the swap took place.
	if err := w.writeLock(); err != nil {
		return w.failed(err)
	}
	for _, c := range j.Caches {
		if err := os.Remove(filepath.Join(j.Expect.Project, c)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintln(w.log, err)
		}
	}
	syncDir(j.Expect.Project)
	return a
}

func (w *worker) swap(vendor string) error {
	stage := w.job.Stage
	if w.job.Absent {
		return rename(vendor, stage, renameNoReplace)
	}
	mode := fs.FileMode(0o755)
	st, err := os.Lstat(vendor)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case !st.IsDir():
		return errors.New("vendor is not a directory")
	default:
		mode = st.Mode().Perm()
	}
	// Moving a directory leaves its rights as they are.
	if err := os.Chmod(stage, mode); err != nil {
		return err
	}
	syncDisk(stage)
	if st == nil {
		return rename(stage, vendor, renameNoReplace)
	}
	if err := exchange(stage, vendor); err != nil {
		return err
	}
	return os.Chmod(stage, 0o700) // the earlier one now
}

// carry copies the plain files at the top of vendor that Composer does not write, such as an .htaccess.
func carry(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	n := 0
	for _, e := range entries {
		if !e.Type().IsRegular() || e.Name() == "autoload.php" || runnable.MatchString(e.Name()) || n == maxCarry {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		b, err := readLimited(filepath.Join(from, e.Name()), maxCarrySize)
		if err != nil {
			continue
		}
		dest := filepath.Join(to, e.Name())
		if _, err := os.Lstat(dest); err == nil {
			continue
		}
		if err := errors.Join(os.WriteFile(dest, b, 0o600), os.Chmod(dest, info.Mode().Perm())); err != nil {
			return err
		}
		n++
	}
	return nil
}

// newMigrations reports whether a package has a database migration now that it did not have before.
func newMigrations(from, to string) bool {
	files, _ := filepath.Glob(filepath.Join(globEscape.Replace(to), "*/*/database/migrations/*.php"))
	for _, f := range files {
		rel, _ := filepath.Rel(to, f)
		if _, err := os.Lstat(filepath.Join(from, rel)); errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

var globEscape = strings.NewReplacer(`*`, `\*`, `?`, `\?`, `[`, `\[`, `\`, `\\`)

func (w *worker) lockTemp() string {
	return filepath.Join(w.job.Expect.Project, filepath.Base(w.job.Stage)+".lock")
}

func (w *worker) writeLock() error {
	file := filepath.Join(w.job.Expect.Project, "composer.lock")
	mode := fs.FileMode(0o644)
	if st, err := os.Lstat(file); err == nil {
		mode = st.Mode().Perm()
	}
	if b, err := readLimited(file, maxFile); err == nil && bytes.Equal(b, w.job.Lock) {
		return nil
	}
	tmp := w.lockTemp()
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(w.job.Lock)
	if err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close()); err == nil {
		err = os.Rename(tmp, file)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// remove deletes the stage, wherever it is, and a composer.lock that was not finished.
func (w *worker) remove() answer {
	for _, p := range []string{w.job.Stage, w.job.To, w.lockTemp()} {
		if p == "" {
			continue
		}
		if !stagePattern.MatchString(strings.TrimSuffix(filepath.Base(p), ".lock")) {
			return answer{Code: CodeFailed}
		}
		if err := removeAll(p); err != nil {
			return w.failed(err)
		}
	}
	return answer{}
}

// removeAll also takes directories that are closed for writing.
func removeAll(p string) error {
	if os.RemoveAll(p) == nil {
		return nil
	}
	_ = filepath.WalkDir(p, func(p string, d fs.DirEntry, _ error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(p)
}

// ---- file system calls Go has no function for ----

const (
	renameNoReplace = 1
	renameExchange  = 2
)

// sysRenameat2 and sysSyncfs are the numbers of the calls.
var sysRenameat2, sysSyncfs = map[string]uintptr{"amd64": 316, "arm64": 276}[runtime.GOARCH], map[string]uintptr{"amd64": 306, "arm64": 267}[runtime.GOARCH]

func exchange(a, b string) error { return rename(a, b, renameExchange) }

func rename(from, to string, flags uintptr) error {
	if sysRenameat2 == 0 {
		return syscall.ENOSYS
	}
	f, err := syscall.BytePtrFromString(from)
	if err != nil {
		return err
	}
	t, err := syscall.BytePtrFromString(to)
	if err != nil {
		return err
	}
	const cwd = -100 // AT_FDCWD; both paths are absolute
	at := cwd
	if _, _, e := syscall.Syscall6(sysRenameat2, uintptr(at), uintptr(unsafe.Pointer(f)), uintptr(at), uintptr(unsafe.Pointer(t)), flags, 0); e != 0 { // #nosec G103
		return &os.LinkError{Op: "renameat2", Old: from, New: to, Err: e}
	}
	return nil
}

// syncDisk writes what is in memory of this file system to the disk: after a power cut vendor must not be there without its
// files.
func syncDisk(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	if sysSyncfs != 0 {
		_, _, _ = syscall.Syscall(sysSyncfs, d.Fd(), 0, 0)
	}
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}
