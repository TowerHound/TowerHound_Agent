package apps

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// How a project gets onto the server (Project.Deployment). What a deployment brings is overwritten by the next one.
const (
	DeployGit      = "git"       // .git in the project or above it
	DeployRelease  = "release"   // releases/<name> behind the link "current"
	DeployRevision = "revision"  // a REVISION file
	DeployPleskGit = "plesk_git" // a repository of the Plesk Git extension in the same subscription
)

var (
	// ErrNotProject: the path is not a directory below one of the roots, or a link is in the way.
	ErrNotProject = errors.New("not a project directory below the scan roots")
	// ErrExcluded: policy.toml [apps] exclude_paths leaves the path out.
	ErrExcluded = errors.New("excluded in policy.toml")
)

// Project is one project directory, opened the way the inventory opens it: links are followed above the scan root and for
// "current" only, so that no customer can lead root to the directory of another one.
type Project struct {
	Path string // real path, without links
	root string // real path of the scan root
	dir  *os.File
}

// OpenProject opens the project the inventory reported as shown. The roots are the scan roots.
func (s Scanner) OpenProject(shown string) (*Project, error) {
	shown = path.Clean(shown)
	if !path.IsAbs(shown) || len(shown) > maxPathBytes {
		return nil, ErrNotProject
	}
	if s.excludedPath(shown) {
		return nil, ErrExcluded
	}
	// The most specific root first, like the inventory.
	roots := slices.Clone(s.Roots)
	slices.SortFunc(roots, func(a, b string) int { return len(path.Clean(b)) - len(path.Clean(a)) })
	for _, r := range roots {
		r = path.Clean(r)
		rel, ok := below(shown, r)
		if !ok || r == "/" {
			continue
		}
		real, err := filepath.EvalSymlinks(r)
		if err != nil || real == "/" {
			return nil, ErrNotProject
		}
		if dir, name := path.Split(rel); name == "current" {
			up := path.Join(real, dir)
			if st, err := os.Lstat(path.Join(up, name)); err == nil && st.Mode()&os.ModeSymlink != 0 {
				release := currentRelease(up, path.Join(r, dir))
				if release == "" {
					return nil, ErrNotProject
				}
				rel = path.Join(dir, "releases", release)
			}
		}
		full := path.Join(real, rel)
		if s.excludedPath(full) {
			return nil, ErrExcluded
		}
		fd, err := (location{real, rel}).open()
		if err != nil {
			return nil, ErrNotProject
		}
		return &Project{Path: full, root: real, dir: os.NewFile(uintptr(fd), full)}, nil
	}
	return nil, ErrNotProject
}

// Root is the real path of the scan root the project was found below.
func (p *Project) Root() string { return p.root }

// Close releases the directory.
func (p *Project) Close() error { return p.dir.Close() }

func (p *Project) fd() int { return int(p.dir.Fd()) }

// Stat returns the directory itself for ".", and otherwise what rel is without following a link. rel is a name or a path
// below the project.
func (p *Project) Stat(rel string) (*syscall.Stat_t, error) {
	var st syscall.Stat_t
	if rel == "." {
		err := syscall.Fstat(p.fd(), &st)
		return &st, err
	}
	dir, name := path.Split(rel)
	parent, err := openBeneath(p.fd(), strings.TrimSuffix(dir, "/"))
	if err != nil {
		return nil, err
	}
	defer syscall.Close(parent)
	// The name is looked up in the opened directory; /proc leads to that one, wherever it was moved.
	st2, err := os.Lstat(path.Join("/proc/self/fd", strconv.Itoa(parent), name))
	if err != nil {
		return nil, err
	}
	sys, ok := st2.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fs.ErrInvalid
	}
	return sys, nil
}

// ReadFile reads a regular file below the project, at most limit bytes. A link is not followed.
func (p *Project) ReadFile(rel string, limit int64) ([]byte, error) {
	return readFile(p.fd(), rel, limit)
}

// IsTooLarge reports whether ReadFile failed because of its limit.
func IsTooLarge(err error) bool { return errors.Is(err, errTooLarge) }

// Deployment tells how the project gets onto the server, "" when there is no sign of a deployment.
func (p *Project) Deployment() string {
	rel, _ := below(p.Path, p.root)
	if path.Base(path.Dir(p.Path)) == "releases" {
		return DeployRelease
	}
	// A project can be a part of the repository.
	for i, at := 0, rel; i < 4; i++ {
		if fd, err := (location{p.root, at}).open(); err == nil {
			_, err := os.Lstat(path.Join("/proc/self/fd", strconv.Itoa(fd), ".git"))
			syscall.Close(fd)
			if err == nil {
				return DeployGit
			}
		}
		if at == "" || at == "." {
			break
		}
		if at = path.Dir(at); at == "." {
			at = ""
		}
	}
	if _, err := p.Stat("REVISION"); err == nil {
		return DeployRevision
	}
	if fd, err := (location{p.root, "git"}).open(); err == nil {
		defer syscall.Close(fd)
		found := false
		eachEntry(fd, "", 1000, func(name string, typ entryType) {
			found = found || typ == entryDir && strings.HasSuffix(name, ".git")
		})
		if found {
			return DeployPleskGit
		}
	}
	return ""
}
