package realtime

import (
	"os"
	"path"
	"path/filepath"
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
	ignoreExt []string // lower case suffixes
	any       bool     // tests: files of any owner and size
}

// readFileFilter reads the engine's list of ignored file name endings.
func readFileFilter(engineDir string) fileFilter {
	var f fileFilter
	b, err := os.ReadFile(filepath.Join(engineDir, "ignore_file_ext"))
	if err != nil {
		return f
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if line = strings.ToLower(strings.TrimSpace(line)); line != "" && !strings.HasPrefix(line, "#") {
			f.ignoreExt = append(f.ignoreExt, line)
		}
	}
	return f
}

// dirCheck remembers which directories are still real ones, for one pass over the queue.
type dirCheck map[string]bool

// real reports whether no part of the directory's path is a symbolic link (any more).
func (c dirCheck) real(dir string) bool {
	ok, known := c[dir]
	if !known {
		p, err := filepath.EvalSymlinks(dir)
		ok = err == nil && p == dir
		c[dir] = ok
	}
	return ok
}

// keep reports whether the file is to be scanned.
func (f fileFilter) keep(p string, dirs dirCheck) bool {
	if !listable(p) || !dirs.real(path.Dir(p)) {
		return false
	}
	var st syscall.Stat_t
	if syscall.Lstat(p, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return false
	}
	if f.any {
		return true
	}
	if st.Uid == 0 || st.Gid == 0 || st.Mode&0o7777 == 0 || st.Size < minFileSize || st.Size > maxFileSize {
		return false
	}
	lower := strings.ToLower(p)
	for _, ext := range f.ignoreExt {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	return true
}
