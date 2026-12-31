package siteblock

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/TowerHound/TowerHound_Agent/internal/fsutil"
)

// maxFile is the largest .htaccess that is touched.
const maxFile = 1 << 20

var (
	errNotOurs = errors.New("not a regular file of this account")
	errChanged = errors.New("the file changed in the meantime")
)

// current is a .htaccess file as it was read; info is nil when there is none.
type current struct {
	path    string
	content []byte
	info    os.FileInfo
}

// read reads a .htaccess file. A link is refused: replacing it would leave the file it points to behind.
func read(path string) (current, error) {
	c := current{path: path}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if errors.Is(err, syscall.ELOOP) {
		return c, errNotOurs
	}
	if err != nil {
		return c, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return c, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || int(st.Uid) != os.Geteuid() || st.Nlink > 1 {
		return c, errNotOurs
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return c, err
	}
	if len(b) > maxFile {
		return c, fmt.Errorf("larger than %d bytes", maxFile)
	}
	c.content, c.info = b, info
	return c, nil
}

// replace writes content over what was read, all at once and with the same permissions. It gives up when the file is not
// the one that was read any more.
func (c current) replace(content []byte) error {
	dir := filepath.Dir(c.path)
	// The name starts with .ht as well: web servers do not hand those out.
	f, err := os.CreateTemp(dir, ".htaccess.towerhound-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	mode := os.FileMode(0o644)
	if c.info != nil {
		mode = c.info.Mode().Perm()
		if err := sameGroup(f, c.info); err != nil {
			return err
		}
	}
	if _, err := f.Write(content); err != nil {
		return err
	}
	if err := errors.Join(f.Chmod(mode), f.Sync()); err != nil {
		return err
	}
	now, err := read(c.path)
	if err != nil {
		return err
	}
	if (now.info == nil) != (c.info == nil) || !bytes.Equal(now.content, c.content) {
		return errChanged
	}
	if c.info == nil {
		err = os.Link(tmp, c.path) // fails when there is a file now
	} else {
		err = os.Rename(tmp, c.path)
	}
	if err != nil {
		return err
	}
	return fsutil.SyncDir(dir)
}

func sameGroup(f *os.File, want os.FileInfo) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	have, ok1 := info.Sys().(*syscall.Stat_t)
	st, ok2 := want.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || have.Gid == st.Gid {
		return nil
	}
	return f.Chown(-1, int(st.Gid))
}

// clean takes the block out of a file and leaves the rest as it is. A file the agent created is removed once nothing else
// is in it.
func clean(path string) (removed bool, err error) {
	c, err := read(path)
	if err != nil {
		// Replaced by something the agent leaves alone. That is fine as long as the block is not in it.
		info, serr := os.Stat(path)
		if errors.Is(serr, os.ErrNotExist) || serr == nil && !info.Mode().IsRegular() {
			return false, nil
		}
		if b, rerr := os.ReadFile(path); rerr == nil && !bytes.Contains(b, []byte(beginMark)) {
			return false, nil
		}
		return false, err
	}
	if c.info == nil {
		return false, nil
	}
	rest, found, created, err := strip(c.content)
	if err != nil || !found {
		return false, err
	}
	if created && len(rest) == 0 {
		return true, os.Remove(path)
	}
	return true, c.replace(rest)
}
