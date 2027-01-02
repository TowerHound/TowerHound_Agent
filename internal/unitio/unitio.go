// Package unitio gives a transient service its input and takes its output, through files.
//
// "systemd-run --pipe" hands the pipes of the agent to systemd over D-Bus. With SELinux neither dbus-broker nor systemd may
// use a pipe of a service, so on AlmaLinux 9 and 10 nothing started by the agent runs, although the same command works from a
// login. A file is opened by systemd itself, by its name. A named pipe does not help: systemd may not write to it either.
package unitio

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Dir is where the files of most runs are: in memory, because a full disk must not keep the agent from putting a site right.
const Dir = "/run/towerhound-units"

// MaxLog is how much of a log is read.
const MaxLog = 8 << 20

// ErrTooLarge: the run wrote more than it may; only the beginning was passed on.
var ErrTooLarge = errors.New("the restricted process wrote too much")

// again is how long a service that had to be ended may go on before the next try.
const again = 2 * time.Second

// Files are the input, the output and the log of one run.
type Files struct {
	dir   string
	stdin bool
}

// leftover is the age from which the files of another run belong to an agent that is gone.
const leftover = 24 * time.Hour

// New creates the files of a run in a directory of their own below parent, which only root can enter. stdin nil: no input.
func New(parent, name string, stdin io.Reader) (*Files, error) {
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	old, _ := os.ReadDir(parent)
	for _, e := range old {
		if st, err := e.Info(); err == nil && time.Since(st.ModTime()) > leftover {
			_ = os.RemoveAll(filepath.Join(parent, e.Name()))
		}
	}
	f := &Files{dir: filepath.Join(parent, name), stdin: stdin != nil}
	_ = os.RemoveAll(f.dir) // an agent that was stopped can start the same step again
	if err := os.Mkdir(f.dir, 0o700); err != nil {
		return nil, err
	}
	err := create(f.path("out"), nil)
	if err == nil {
		err = create(f.path("log"), nil)
	}
	if err == nil && stdin != nil {
		err = create(f.path("in"), stdin)
	}
	if err != nil {
		f.Remove()
		return nil, err
	}
	return f, nil
}

func create(path string, content io.Reader) error {
	w, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if content != nil {
		_, err = io.Copy(w, content)
	}
	if e := w.Close(); err == nil {
		err = e
	}
	return err
}

func (f *Files) path(name string) string { return filepath.Join(f.dir, name) }

// Args are the arguments of systemd-run that connect the files; they take the place of --pipe.
func (f *Files) Args() []string {
	in := "null"
	if f.stdin {
		in = "file:" + f.path("in")
	}
	return []string{"-p", "StandardInput=" + in, "-p", "StandardOutput=file:" + f.path("out"), "-p", "StandardError=file:" + f.path("log")}
}

// Watch calls stop once the output and the log together are larger than limit: nobody reads along who could stop taking them,
// and neither the memory nor the disk may fill up. A stop that fails is
// tried again. The function it returns ends the watch.
func (f *Files) Watch(limit int64, stop func()) (end func()) {
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				if size(f.path("out"))+size(f.path("log")) > limit {
					stop()
					tick.Reset(again)
				}
			}
		}
	}()
	return func() { close(done) }
}

func size(path string) int64 {
	st, err := os.Lstat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// Copy passes on what the run wrote: limit bytes of the output and MaxLog of the log at most. The service has the files
// themselves and can give them any size without writing a byte, so their size must not decide how long this takes.
func (f *Files) Copy(out io.Writer, limit int64, log io.Writer) error {
	err := pass(out, f.path("out"), limit)
	if e := pass(log, f.path("log"), MaxLog); err == nil {
		err = e
	}
	return err
}

func pass(w io.Writer, path string, limit int64) error {
	r, err := os.Open(path)
	if err != nil {
		return err
	}
	defer r.Close()
	if _, err = io.Copy(w, io.LimitReader(r, limit)); err == nil && size(path) > limit {
		err = ErrTooLarge
	}
	return err
}

// Remove deletes the files.
func (f *Files) Remove() { _ = os.RemoveAll(f.dir) }
