package realtime

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

// Sizes of the files the engine looks at in its daily scan.
const (
	minFileSize = 25
	maxFileSize = 2047 << 10
)

// fileFilter applies the limits of the engine's own search, which it does not apply to a list of files.
type fileFilter struct {
	ignoreExt   []string // lower case suffixes
	ignorePaths []*regexp.Regexp
	any         bool // tests: files of any owner and size
}

// readFileFilter reads the engine's lists of ignored file name endings and paths. The engine sees copies of the files, so
// it cannot apply the second one itself.
func readFileFilter(engineDir string) fileFilter {
	var f fileFilter
	for _, line := range readLines(filepath.Join(engineDir, "ignore_file_ext")) {
		if line = strings.ToLower(strings.TrimSpace(line)); line != "" && !strings.HasPrefix(line, "#") {
			f.ignoreExt = append(f.ignoreExt, line)
		}
	}
	for _, line := range readLines(filepath.Join(engineDir, "ignore_paths")) {
		if line == "" {
			continue
		}
		re, err := regexp.Compile(line)
		if err == nil && absolute(line) {
			re, err = regexp.Compile("^(?:" + line + ")")
		}
		if err != nil {
			re = regexp.MustCompile(regexp.QuoteMeta(line))
		}
		f.ignorePaths = append(f.ignorePaths, re)
	}
	return f
}

// absolute reports whether a pattern is the path of something on this server. The engine would also ignore a directory of
// a site with that path in its own; a part of a path like "/cache/" may match anywhere.
func absolute(line string) bool {
	if !strings.HasPrefix(line, "/") {
		return false
	}
	if _, err := os.Lstat(line); err == nil {
		return true
	}
	parent := path.Dir(path.Clean(line))
	_, err := os.Lstat(parent)
	return parent != "/" && err == nil
}

func readLines(file string) []string {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	return strings.Split(string(b), "\n")
}

// dirCheck remembers which directories are still real ones, for one pass over the queue.
type dirCheck map[string]error

// real returns errSkip if a part of the directory's path is a symbolic link or gone, and errDenied if that cannot be told.
func (c dirCheck) real(dir string) error {
	err, known := c[dir]
	if !known {
		var p string
		switch p, err = filepath.EvalSymlinks(dir); {
		case denied(err):
			err = errDenied
		case err != nil || p != dir:
			err = errSkip
		}
		c[dir] = err
	}
	return err
}

// keep reports whether the file is to be scanned.
func (f fileFilter) keep(p string, dirs dirCheck) bool { return f.check(p, dirs) == nil }

// check returns errSkip for a file that is not to be scanned, and errDenied for one the agent cannot look at now.
func (f fileFilter) check(p string, dirs dirCheck) error {
	if len(p) >= maxPath {
		return errSkip
	}
	if err := dirs.real(path.Dir(p)); err != nil {
		return err
	}
	var st syscall.Stat_t
	switch err := syscall.Lstat(p, &st); {
	case denied(err):
		return errDenied
	case err != nil || !f.keepFile(p, &st):
		return errSkip
	}
	return nil
}

// keepFile is keep for a file whose attributes are known.
func (f fileFilter) keepFile(p string, st *syscall.Stat_t) bool {
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return false
	}
	if f.any {
		return true
	}
	if st.Uid == 0 || st.Gid == 0 || st.Size < minFileSize || st.Size > maxFileSize {
		return false
	}
	lower := strings.ToLower(p)
	return !slices.ContainsFunc(f.ignoreExt, func(ext string) bool { return strings.HasSuffix(lower, ext) }) &&
		!slices.ContainsFunc(f.ignorePaths, func(re *regexp.Regexp) bool { return re.MatchString(p) })
}
