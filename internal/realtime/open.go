package realtime

import (
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
)

// openPath is O_PATH: the descriptor names a file without opening it.
const openPath = 0x200000

// maxPath is the longest path the kernel takes, with its final zero byte.
const maxPath = 4096

var errOther = errors.New("not a file of that type")

// openReal opens the regular file, or with S_IFDIR the directory, at p for reading. The path belongs to somebody else who
// may change it at any time. No part of it is followed as a link, and nothing but a file of the wanted type is ever
// opened: opening a device or a pipe can block or do something.
func openReal(p string, kind uint32) (*os.File, *syscall.Stat_t, error) {
	at, err := syscall.Open("/", openPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var st syscall.Stat_t
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, name := range parts {
		flags := openPath | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		if i < len(parts)-1 {
			flags |= syscall.O_DIRECTORY
		}
		next, err := syscall.Openat(at, name, flags, 0)
		syscall.Close(at)
		if err != nil {
			return nil, nil, err
		}
		at = next
	}
	return reopen(at, p, kind, &st)
}

// openBelow opens a directory in an open one.
func openBelow(dir *os.File, name, p string) (*os.File, error) {
	fd, err := syscall.Openat(int(dir.Fd()), name, openPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	f, _, err := reopen(fd, p, syscall.S_IFDIR, &st)
	return f, err
}

// reopen turns the descriptor of a name into one for reading and closes the first.
func reopen(at int, p string, kind uint32, st *syscall.Stat_t) (*os.File, *syscall.Stat_t, error) {
	defer syscall.Close(at)
	if err := syscall.Fstat(at, st); err != nil {
		return nil, nil, err
	}
	if st.Mode&syscall.S_IFMT != kind {
		return nil, nil, errOther
	}
	// O_NONBLOCK: a lease its owner holds on the file must not hold up the agent.
	fd, err := syscall.Open("/proc/self/fd/"+itoa(at), syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(fd), p), st, nil
}

// errSkip means that a file is not to be scanned (any more).
var errSkip = errors.New("skipped")

// errDenied means that the agent may not read a file or a directory above it. That can change without an event.
var errDenied = errors.New("no permission to read the file")

func denied(err error) bool { return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) }

// copyFile copies the changed file p to dst, which does not exist yet, and returns its size. The error is errSkip when p is
// gone or was replaced, errHeld or errDenied when it cannot be read right now, and any other one is a problem of the
// agent's own disk.
func copyFile(p, dst string, filter fileFilter) (int64, error) {
	src, st, err := openReal(p, syscall.S_IFREG)
	switch {
	case errors.Is(err, syscall.EWOULDBLOCK):
		return 0, errHeld
	case denied(err):
		return 0, errDenied
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE), errors.Is(err, syscall.ENOMEM):
		return 0, err
	case err != nil || !filter.keepFile(p, st):
		if src != nil {
			src.Close()
		}
		return 0, errSkip
	}
	defer src.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(readFrom{src}, maxFileSize+1))
	if e := out.Close(); err == nil {
		err = e
	}
	var read *readError
	if errors.As(err, &read) || err == nil && n > maxFileSize {
		os.Remove(dst)
		return 0, errSkip
	}
	return n, err
}

var errHeld = errors.New("the file is in use")

// readFrom marks the errors of the file that is read, which are not the agent's.
type readFrom struct{ f *os.File }

type readError struct{ error }

func (r readFrom) Read(b []byte) (int, error) {
	n, err := r.f.Read(b)
	if err != nil && err != io.EOF {
		err = &readError{err}
	}
	return n, err
}
